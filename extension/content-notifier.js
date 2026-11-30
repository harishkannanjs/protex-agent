// Protex Autonomous Guardian — Starlight In-Page Notification Controller
// Injects an isolated Shadow-DOM alert overlay above the extension in the Starlight theme
// whenever the Autonomous Agent detects critical policy liabilities or exposed records.

(() => {
  "use strict";

  if (window.__protexContentNotifierLoaded) return;
  window.__protexContentNotifierLoaded = true;

  const HOST_ID = "protex-starlight-notification-root";
  let activeNotificationTimer = null;
  let remainingMs = 15000;
  let timerStart = null;
  let isHovered = false;

  function getOrCreateHost() {
    let host = document.getElementById(HOST_ID);
    if (!host) {
      host = document.createElement("div");
      host.id = HOST_ID;
      host.style.position = "fixed";
      host.style.top = "0";
      host.style.left = "0";
      host.style.width = "100%";
      host.style.height = "0";
      host.style.overflow = "visible";
      host.style.zIndex = "2147483647";
      host.style.pointerEvents = "none";
      (document.body || document.documentElement).appendChild(host);
    }
    if (!host.shadowRoot) {
      host.attachShadow({ mode: "open" });
    }
    return host;
  }

  function dismissNotification(container) {
    if (!container) return;
    if (activeNotificationTimer) {
      clearTimeout(activeNotificationTimer);
      activeNotificationTimer = null;
    }
    container.classList.add("starlight-closing");
    setTimeout(() => {
      const host = document.getElementById(HOST_ID);
      if (host && host.shadowRoot) {
        host.shadowRoot.innerHTML = "";
      }
    }, 320);
  }

  function renderStarlightNotification(payload) {
    if (!payload) return;

    const host = getOrCreateHost();
    const shadow = host.shadowRoot;
    shadow.innerHTML = "";

    const platform = (payload.platformName || "Web Target").trim();
    const targetUrl = (payload.targetUrl || window.location.href || "").trim();
    const hasCriticalPolicy = Boolean(payload.hasCriticalPolicy);
    const hasCriticalBreach = Boolean(payload.hasCriticalBreach);
    const hasCanary = Boolean(payload.hasCanary);

    const style = document.createElement("style");
    style.textContent = `
      :host {
        --bg: #15161B;
        --bg-deep: #101116;
        --surface: #1B1C22;
        --surface-2: #22232A;
        --surface-recessed: #121317;
        --border: rgba(255, 255, 255, 0.08);
        --border-strong: rgba(255, 255, 255, 0.14);
        --border-glow: rgba(229, 72, 77, 0.55);
        --text: #FFFFFF;
        --text-body: #C9CAD1;
        --text-secondary: #9A9BA4;
        --text-muted: #6B6C75;
        --gold: #E8A64B;
        --gold-glow: rgba(232, 166, 75, 0.35);
        --red: #E5484D;
        --red-light: #FF686D;
        --red-bg: rgba(229, 72, 77, 0.12);
        --red-glow: rgba(229, 72, 77, 0.45);
        --font-sans: "Inter", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        --font-mono: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      }

      * {
        box-sizing: border-box;
        margin: 0;
        padding: 0;
      }

      @keyframes starlightSlideIn {
        0% {
          opacity: 0;
          transform: translateY(-24px) scale(0.96);
        }
        70% {
          transform: translateY(3px) scale(1.005);
        }
        100% {
          opacity: 1;
          transform: translateY(0) scale(1);
        }
      }

      @keyframes starlightSlideOut {
        0% {
          opacity: 1;
          transform: translateY(0) scale(1);
        }
        100% {
          opacity: 0;
          transform: translateY(-20px) scale(0.96);
        }
      }

      @keyframes pulseGlow {
        0%, 100% {
          box-shadow: 0 0 8px #FF4D52, 0 0 16px rgba(229, 72, 77, 0.5);
          opacity: 1;
        }
        50% {
          box-shadow: 0 0 3px #FF4D52, 0 0 6px rgba(229, 72, 77, 0.2);
          opacity: 0.65;
        }
      }

      @keyframes ambientShimmer {
        0%, 100% { opacity: 0.35; }
        50% { opacity: 0.55; }
      }

      .starlight-container {
        position: fixed;
        top: 20px;
        right: 24px;
        width: 390px;
        max-width: calc(100vw - 36px);
        background: linear-gradient(135deg, rgba(21, 22, 27, 0.96) 0%, rgba(27, 28, 34, 0.98) 100%);
        background-color: var(--bg);
        background-image: radial-gradient(rgba(255, 255, 255, 0.04) 1px, transparent 1px);
        background-size: 16px 16px;
        backdrop-filter: blur(24px) saturate(180%);
        -webkit-backdrop-filter: blur(24px) saturate(180%);
        border: 1px solid var(--border-glow);
        border-radius: 12px;
        box-shadow: 0 16px 44px -8px rgba(0, 0, 0, 0.85),
                    0 0 28px -4px rgba(229, 72, 77, 0.38),
                    inset 0 1px 0 rgba(255, 255, 255, 0.15);
        color: var(--text);
        font-family: var(--font-sans);
        font-size: 12px;
        line-height: 1.5;
        pointer-events: auto;
        overflow: hidden;
        animation: starlightSlideIn 0.36s cubic-bezier(0.16, 1, 0.3, 1) forwards;
        z-index: 2147483647;
        transition: transform 0.2s ease, box-shadow 0.2s ease;
      }

      .starlight-container:hover {
        box-shadow: 0 20px 50px -8px rgba(0, 0, 0, 0.9),
                    0 0 34px -2px rgba(229, 72, 77, 0.5),
                    inset 0 1px 0 rgba(255, 255, 255, 0.22);
      }

      .starlight-container.starlight-closing {
        animation: starlightSlideOut 0.3s cubic-bezier(0.4, 0, 1, 1) forwards !important;
      }

      .ambient-glow {
        position: absolute;
        top: -40px;
        left: 50%;
        transform: translateX(-50%);
        width: 320px;
        height: 110px;
        background: radial-gradient(ellipse 70% 60% at 50% 0%, rgba(229, 72, 77, 0.36), transparent 75%);
        pointer-events: none;
        animation: ambientShimmer 4s ease-in-out infinite;
      }

      .top-hairline {
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 1px;
        background: linear-gradient(90deg, transparent 0%, rgba(255, 255, 255, 0.35) 50%, transparent 100%);
      }

      .starlight-header {
        position: relative;
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 12px 14px 10px 14px;
        border-bottom: 1px solid var(--border);
      }

      .header-left {
        display: flex;
        align-items: center;
        gap: 8px;
      }

      .shield-icon {
        width: 16px;
        height: 16px;
        flex-shrink: 0;
        color: var(--gold);
        filter: drop-shadow(0 0 6px rgba(232, 166, 75, 0.5));
      }

      .brand-title {
        font-family: var(--font-sans);
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #FFFFFF;
      }

      .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 2px 7px;
        border-radius: 999px;
        background: var(--red-bg);
        border: 1px solid rgba(229, 72, 77, 0.45);
        color: var(--red-light);
        font-family: var(--font-mono);
        font-size: 9px;
        font-weight: 700;
        letter-spacing: 0.06em;
        text-transform: uppercase;
      }

      .status-dot {
        width: 6px;
        height: 6px;
        border-radius: 50%;
        background: #FF4D52;
        animation: pulseGlow 1.8s infinite;
      }

      .close-btn {
        background: transparent;
        border: none;
        color: var(--text-secondary);
        width: 24px;
        height: 24px;
        border-radius: 4px;
        display: flex;
        align-items: center;
        justify-content: center;
        cursor: pointer;
        font-size: 14px;
        line-height: 1;
        transition: color 0.15s ease, background 0.15s ease;
      }

      .close-btn:hover {
        color: #FFFFFF;
        background: rgba(255, 255, 255, 0.08);
      }

      .starlight-body {
        padding: 12px 14px;
        display: flex;
        flex-direction: column;
        gap: 9px;
      }

      .target-context-bar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-family: var(--font-mono);
        font-size: 10px;
        color: var(--text-secondary);
        padding-bottom: 2px;
      }

      .target-platform {
        color: var(--gold);
        font-weight: 700;
        letter-spacing: 0.02em;
        max-width: 220px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      .target-trigger {
        font-size: 9px;
        color: var(--text-muted);
        letter-spacing: 0.04em;
        text-transform: uppercase;
      }

      .threat-card {
        background: rgba(18, 19, 23, 0.7);
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 9px 11px;
        display: flex;
        gap: 9px;
        align-items: flex-start;
      }

      .threat-card.policy-threat {
        border-left: 3px solid var(--red);
      }

      .threat-card.breach-threat {
        border-left: 3px solid #E8A64B;
      }

      .threat-card.canary-threat {
        border-left: 3px solid #FF4D52;
        background: rgba(229, 72, 77, 0.14);
      }

      .threat-icon {
        font-size: 14px;
        line-height: 1.2;
        flex-shrink: 0;
      }

      .threat-content {
        display: flex;
        flex-direction: column;
        gap: 3px;
        flex: 1;
        min-width: 0;
      }

      .threat-title {
        font-size: 11px;
        font-weight: 700;
        color: #FFFFFF;
        letter-spacing: 0.02em;
      }

      .policy-threat .threat-title {
        color: var(--red-light);
      }

      .breach-threat .threat-title {
        color: var(--gold);
      }

      .canary-threat .threat-title {
        color: #FF686D;
      }

      .threat-desc {
        font-size: 11px;
        color: var(--text-body);
        line-height: 1.4;
        display: -webkit-box;
        -webkit-line-clamp: 3;
        -webkit-box-orient: vertical;
        overflow: hidden;
      }

      .starlight-footer {
        padding: 9px 14px 12px 14px;
        display: flex;
        align-items: center;
        justify-content: space-between;
        border-top: 1px solid var(--border);
        background: rgba(18, 19, 23, 0.4);
      }

      .inspect-btn {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        background: rgba(232, 166, 75, 0.12);
        border: 1px solid var(--gold-glow);
        color: var(--gold);
        font-family: var(--font-sans);
        font-size: 11px;
        font-weight: 600;
        padding: 6px 12px;
        border-radius: 6px;
        cursor: pointer;
        text-decoration: none;
        transition: all 0.15s ease;
        box-shadow: 0 0 12px rgba(232, 166, 75, 0.2);
      }

      .inspect-btn:hover {
        background: rgba(232, 166, 75, 0.22);
        border-color: var(--gold);
        box-shadow: 0 0 18px rgba(232, 166, 75, 0.45);
        color: #FFFFFF;
        transform: translateY(-1px);
      }

      .dismiss-btn {
        background: transparent;
        border: none;
        color: var(--text-secondary);
        font-size: 11px;
        cursor: pointer;
        padding: 6px 8px;
        border-radius: 4px;
        transition: color 0.15s ease;
      }

      .dismiss-btn:hover {
        color: #FFFFFF;
      }

      .progress-bar-container {
        position: absolute;
        bottom: 0;
        left: 0;
        right: 0;
        height: 2px;
        background: rgba(255, 255, 255, 0.06);
      }

      .progress-bar-fill {
        height: 100%;
        width: 100%;
        background: linear-gradient(90deg, var(--red) 0%, var(--gold) 100%);
        transform-origin: left;
        transition: transform 0.1s linear;
      }
    `;

    const container = document.createElement("div");
    container.className = "starlight-container";
    container.setAttribute("role", "alert");
    container.setAttribute("aria-live", "assertive");

    // Ambient top glow
    const ambientGlow = document.createElement("div");
    ambientGlow.className = "ambient-glow";
    container.appendChild(ambientGlow);

    // Top hairline
    const topHairline = document.createElement("div");
    topHairline.className = "top-hairline";
    container.appendChild(topHairline);

    // Header
    const header = document.createElement("div");
    header.className = "starlight-header";

    const headerLeft = document.createElement("div");
    headerLeft.className = "header-left";

    headerLeft.innerHTML = `
      <svg class="shield-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
        <path d="m9 12 2 2 4-4" stroke-width="2.5"/>
      </svg>
      <span class="brand-title">Protex Guardian</span>
      <span class="status-pill">
        <span class="status-dot"></span>
        CRITICAL ALERT
      </span>
    `;

    const closeBtn = document.createElement("button");
    closeBtn.className = "close-btn";
    closeBtn.title = "Dismiss alert";
    closeBtn.innerHTML = "✕";
    closeBtn.addEventListener("click", () => dismissNotification(container));

    header.appendChild(headerLeft);
    header.appendChild(closeBtn);
    container.appendChild(header);

    // Body
    const body = document.createElement("div");
    body.className = "starlight-body";

    // Target context bar
    const contextBar = document.createElement("div");
    contextBar.className = "target-context-bar";
    contextBar.innerHTML = `
      <span class="target-platform" title="${targetUrl}">${platform.toUpperCase()}</span>
      <span class="target-trigger">AGENT AUTO-SCAN</span>
    `;
    body.appendChild(contextBar);

    // Policy Threat Card
    if (hasCriticalPolicy) {
      const card = document.createElement("div");
      card.className = "threat-card policy-threat";
      card.innerHTML = `
        <div class="threat-icon">⚠️</div>
        <div class="threat-content">
          <div class="threat-title">Critical Policy Liability</div>
          <div class="threat-desc">${escapeHtml(payload.policyReason || "High-risk terms detected: forced arbitration, unilateral changes, or broad tracking/monetization clauses.")}</div>
        </div>
      `;
      body.appendChild(card);
    }

    // Breach Threat Card
    if (hasCriticalBreach) {
      const card = document.createElement("div");
      card.className = "threat-card breach-threat";
      card.innerHTML = `
        <div class="threat-icon">🚨</div>
        <div class="threat-content">
          <div class="threat-title">Public Breach Records Identified</div>
          <div class="threat-desc">${escapeHtml(payload.breachReason || "Active records confirmed in XposedOrNot corpus. Compromised credentials or exposed identifiers detected.")}</div>
        </div>
      `;
      body.appendChild(card);
    }

    // Canary Trip Card
    if (hasCanary) {
      const card = document.createElement("div");
      card.className = "threat-card canary-threat";
      card.innerHTML = `
        <div class="threat-icon">⚡</div>
        <div class="threat-content">
          <div class="threat-title">Canary Trip Triggered</div>
          <div class="threat-desc">Tracking canary broadcast detected on target domain. Emergency isolation engaged.</div>
        </div>
      `;
      body.appendChild(card);
    }

    container.appendChild(body);

    // Footer with Actions
    const footer = document.createElement("div");
    footer.className = "starlight-footer";

    const inspectBtn = document.createElement("button");
    inspectBtn.className = "inspect-btn";
    inspectBtn.innerHTML = `
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        <rect x="3" y="3" width="18" height="18" rx="2" ry="2"/>
        <line x1="15" y1="3" x2="15" y2="21"/>
      </svg>
      Inspect in Protex
    `;
    inspectBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({
        type: "OPEN_SIDEPANEL_COMMAND",
        targetUrl: targetUrl
      }).catch(() => {});
      dismissNotification(container);
    });

    const dismissBtn = document.createElement("button");
    dismissBtn.className = "dismiss-btn";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", () => dismissNotification(container));

    footer.appendChild(inspectBtn);
    footer.appendChild(dismissBtn);
    container.appendChild(footer);

    // Auto-dismiss progress bar
    const progressContainer = document.createElement("div");
    progressContainer.className = "progress-bar-container";
    const progressBar = document.createElement("div");
    progressBar.className = "progress-bar-fill";
    progressContainer.appendChild(progressBar);
    container.appendChild(progressContainer);

    shadow.appendChild(style);
    shadow.appendChild(container);

    // Countdown timer with pause on hover
    remainingMs = 15000;
    timerStart = Date.now();

    function updateProgress() {
      if (!isHovered) {
        const elapsed = Date.now() - timerStart;
        const progress = Math.max(0, 1 - (elapsed / 15000));
        progressBar.style.transform = `scaleX(${progress})`;
        if (elapsed >= 15000) {
          dismissNotification(container);
          return;
        }
      }
      activeNotificationTimer = requestAnimationFrame(updateProgress);
    }

    container.addEventListener("mouseenter", () => {
      isHovered = true;
    });

    container.addEventListener("mouseleave", () => {
      isHovered = false;
    });

    activeNotificationTimer = requestAnimationFrame(updateProgress);
  }

  function escapeHtml(str) {
    if (!str || typeof str !== "string") return "";
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  // Runtime Message Listener
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!message || typeof message !== "object") return;

    if (message.type === "PROTEX_SHOW_STARLIGHT_NOTIFICATION") {
      renderStarlightNotification(message.payload);
      sendResponse({ status: "rendered" });
      return true;
    }

    if (message.type === "PROTEX_DISMISS_STARLIGHT_NOTIFICATION") {
      const host = document.getElementById(HOST_ID);
      if (host && host.shadowRoot) {
        const container = host.shadowRoot.querySelector(".starlight-container");
        if (container) dismissNotification(container);
      }
      sendResponse({ status: "dismissed" });
      return true;
    }
  });

})();
