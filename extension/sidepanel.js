// Protex Sidepanel Controller

const API_BASE_URL = "http://localhost:8000";

let currentTabId = null;
let currentUrl = "";
let currentGeneration = null;
let panelWindowId = null;
let tabInfoSequence = 0;
let pendingScan = null;
let isTerminated = false;
let resetInProgress = false;
let observedControlGeneration = null;
const retiredWorkerEpochs = new Set();
let dashboardSequence = 0;
let localKillSequence = 0;
let unacknowledgedKill = null;
let controlActionSequence = 0;
let observedBackendGeneration = null;
let pendingReset = null;

// DOM Element References
const targetUrlEl = document.getElementById("targetUrl");
const statusBadgeEl = document.getElementById("statusBadge");
const statusDotEl = document.getElementById("statusDot");
const statusTextEl = document.getElementById("statusText");
const scanBtn = document.getElementById("scanBtn");
const headlessStatus = document.getElementById("headlessStatus");
const killBtn = document.getElementById("killBtn");
const resultsSection = document.getElementById("resultsSection");
const policyCard = document.getElementById("policyCard");
const policyBadge = document.getElementById("policyBadge");
const policyDetails = document.getElementById("policyDetails");
const resolvedUrlDisplay = document.getElementById("resolvedUrlDisplay");
const breachCard = document.getElementById("breachCard");
const breachBadge = document.getElementById("breachBadge");
const breachDetails = document.getElementById("breachDetails");
const breachMetaPill = document.getElementById("breachMetaPill");
const breachMetaTags = document.getElementById("breachMetaTags");
const draftLegalBtn = document.getElementById("draftLegalBtn");
const draftBtnText = document.getElementById("draftBtnText");
const draftBtnIcon = document.getElementById("draftBtnIcon");
const captureBtn = document.getElementById("captureBtn");
const capturePreviewCard = document.getElementById("capturePreviewCard");
const closeCaptureBtn = document.getElementById("closeCaptureBtn");
const confirmCaptureBtn = document.getElementById("confirmCaptureBtn");
const captureSummary = document.getElementById("captureSummary");
let activeCaptureData = null;
let lastDisplayedScan = null;

// Mail MCP DOM Elements & State
const mailMcpCard = document.getElementById("mailMcpCard");
const mailMcpBadge = document.getElementById("mailMcpBadge");
const mailMcpSubtitle = document.getElementById("mailMcpSubtitle");
const mailMcpAccountInfo = document.getElementById("mailMcpAccountInfo");
const mailMcpAddress = document.getElementById("mailMcpAddress");
const mailMcpUnconnected = document.getElementById("mailMcpUnconnected");
const mailThreadCount = document.getElementById("mailThreadCount");
const openMailSetupBtn = document.getElementById("openMailSetupBtn");
const closeMailSetupBtn = document.getElementById("closeMailSetupBtn");
const mailMcpSetupPanel = document.getElementById("mailMcpSetupPanel");
const setupGuerrillaBtn = document.getElementById("setupGuerrillaBtn");
const mailInboxBtn = document.getElementById("mailInboxBtn");
const mailSyncBtn = document.getElementById("mailSyncBtn");
const mailDisconnectBtn = document.getElementById("mailDisconnectBtn");
const mailProviderBadge = document.getElementById("mailProviderBadge");
const mcpTabGuerrillaBtn = document.getElementById("mcpTabGuerrillaBtn");
const mcpTabRealBtn = document.getElementById("mcpTabRealBtn");
const mcpGuerrillaPanel = document.getElementById("mcpGuerrillaPanel");
const mcpRealPanel = document.getElementById("mcpRealPanel");
const realMailPreset = document.getElementById("realMailPreset");
const realMailPresetHint = document.getElementById("realMailPresetHint");
const realMailEmail = document.getElementById("realMailEmail");
const realMailPassword = document.getElementById("realMailPassword");
const toggleRealAdvancedBtn = document.getElementById("toggleRealAdvancedBtn");
const realMailAdvancedDrawer = document.getElementById("realMailAdvancedDrawer");
const realMailSmtpHost = document.getElementById("realMailSmtpHost");
const realMailSmtpPort = document.getElementById("realMailSmtpPort");
const realMailImapHost = document.getElementById("realMailImapHost");
const realMailImapPort = document.getElementById("realMailImapPort");
const realMailUseTls = document.getElementById("realMailUseTls");
const realMailStatusMsg = document.getElementById("realMailStatusMsg");
const connectRealMailBtn = document.getElementById("connectRealMailBtn");
let mailMcpConnected = false;
let mailMcpEmail = "";

// Dual-Negative Report CTA & Modals
const dualNegativeContainer = document.getElementById("dualNegativeContainer");
const reportViolationBtn = document.getElementById("reportViolationBtn");
const reportModalOverlay = document.getElementById("reportModalOverlay");
const closeReportModalBtn = document.getElementById("closeReportModalBtn");
const cancelReportBtn = document.getElementById("cancelReportBtn");
const confirmSendReportBtn = document.getElementById("confirmSendReportBtn");
const openMailClientBtn = document.getElementById("openMailClientBtn");
const copyReportBtn = document.getElementById("copyReportBtn");
const reportRecipientInput = document.getElementById("reportRecipientInput");
const reportSenderInput = document.getElementById("reportSenderInput");
const reportSubjectInput = document.getElementById("reportSubjectInput");
const reportBodyTextarea = document.getElementById("reportBodyTextarea");
const conversationModalOverlay = document.getElementById("conversationModalOverlay");
const closeConversationModalBtn = document.getElementById("closeConversationModalBtn");
const syncThreadInboxBtn = document.getElementById("syncThreadInboxBtn");
const simulateReplyBtn = document.getElementById("simulateReplyBtn");
const conversationThreadList = document.getElementById("conversationThreadList");
const activeMailboxDisplay = document.getElementById("activeMailboxDisplay");

// Agent Mode DOM Elements & State
const agentModeCard = document.getElementById("agentModeCard");
const agentModeBadge = document.getElementById("agentModeBadge");
const agentModeToggle = document.getElementById("agentModeToggle");
let isAgentModeEnabled = false;
let agentModeDebounceTimer = null;
const AGENT_MODE_STORAGE_KEY = "protex_agent_mode_enabled";
const AGENT_MODE_DAILY_KEY = "protex_agent_daily_scans";
const auditItemExpandedState = new Map();

function getTodayDateString() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function extractDomain(url) {
  if (!url || typeof url !== "string") return "";
  try {
    const u = new URL(url);
    if (u.protocol === "http:" || u.protocol === "https:") {
      return u.hostname.toLowerCase();
    }
  } catch {}
  return "";
}

const KNOWN_PLATFORM_MAP = {
  google: "Google",
  github: "GitHub",
  slack: "Slack",
  amazon: "Amazon",
  microsoft: "Microsoft",
  apple: "Apple",
  netflix: "Netflix",
  spotify: "Spotify",
  openai: "OpenAI",
  chatgpt: "ChatGPT",
  notion: "Notion",
  reddit: "Reddit",
  twitter: "X (Twitter)",
  x: "X (Twitter)",
  facebook: "Facebook",
  meta: "Meta",
  instagram: "Instagram",
  tiktok: "TikTok",
  linkedin: "LinkedIn",
  youtube: "YouTube",
  discord: "Discord",
  zoom: "Zoom",
  dropbox: "Dropbox",
  stripe: "Stripe",
  paypal: "PayPal",
  ebay: "eBay",
  adobe: "Adobe",
  uber: "Uber",
  lyft: "Lyft",
  cloudflare: "Cloudflare",
  salesforce: "Salesforce",
  gitlab: "GitLab",
  stackoverflow: "Stack Overflow",
  steampowered: "Steam",
  live: "Microsoft Live",
  bbc: "BBC",
  cnn: "CNN",
  nytimes: "The New York Times",
};

const TWO_PART_TLDS = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
  "co.jp", "ne.jp", "co.in", "net.in", "org.in", "gov.in", "com.br",
  "com.sg", "com.mx", "co.nz", "co.za", "com.tw", "com.cn"
]);

function extractPlatformName(url) {
  const host = extractDomain(url);
  if (!host) return "";
  const parts = host.split(".");
  if (parts.length === 1) return parts[0].charAt(0).toUpperCase() + parts[0].slice(1);
  let sld = parts[parts.length - 2];
  if (parts.length >= 3) {
    const twoPart = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (TWO_PART_TLDS.has(twoPart)) {
      sld = parts[parts.length - 3];
    }
  }
  if (KNOWN_PLATFORM_MAP[sld]) return KNOWN_PLATFORM_MAP[sld];
  return sld.replace(/[-_]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

async function isDomainScannedToday(domain) {
  if (!domain) return false;
  try {
    const today = getTodayDateString();
    const stored = await chrome.storage.local.get([AGENT_MODE_DAILY_KEY]);
    const dailyMap = stored && stored[AGENT_MODE_DAILY_KEY] ? stored[AGENT_MODE_DAILY_KEY] : {};
    const todayList = Array.isArray(dailyMap[today]) ? dailyMap[today] : [];
    return todayList.includes(domain);
  } catch {
    return false;
  }
}

async function recordDomainScannedToday(domain) {
  if (!domain) return;
  try {
    const today = getTodayDateString();
    const stored = await chrome.storage.local.get([AGENT_MODE_DAILY_KEY]);
    const dailyMap = stored && stored[AGENT_MODE_DAILY_KEY] ? stored[AGENT_MODE_DAILY_KEY] : {};
    const todayList = Array.isArray(dailyMap[today]) ? dailyMap[today] : [];
    if (!todayList.includes(domain)) {
      todayList.push(domain);
    }
    // Clean up older dates to preserve storage
    const newDailyMap = { [today]: todayList };
    await chrome.storage.local.set({ [AGENT_MODE_DAILY_KEY]: newDailyMap });
  } catch (err) {
    console.debug("Failed to record scanned domain:", err);
  }
}

function updateAgentModeUI(enabled) {
  isAgentModeEnabled = Boolean(enabled);
  if (agentModeToggle) agentModeToggle.checked = isAgentModeEnabled;
  if (agentModeBadge) {
    if (isAgentModeEnabled) {
      agentModeBadge.textContent = "ACTIVE";
      agentModeBadge.className = "agent-mode-badge badge-active";
    } else {
      agentModeBadge.textContent = "OFF";
      agentModeBadge.className = "agent-mode-badge badge-off";
    }
  }
  if (agentModeCard) {
    agentModeCard.classList.toggle("is-active", isAgentModeEnabled);
  }
}

async function initAgentMode() {
  try {
    const stored = await chrome.storage.local.get([AGENT_MODE_STORAGE_KEY]);
    isAgentModeEnabled = Boolean(stored && stored[AGENT_MODE_STORAGE_KEY]);
    updateAgentModeUI(isAgentModeEnabled);
  } catch {
    updateAgentModeUI(false);
  }
  updateHourlyStatusUI();

  if (agentModeToggle) {
    agentModeToggle.addEventListener("change", async () => {
      const nextState = agentModeToggle.checked;
      updateAgentModeUI(nextState);
      try {
        await chrome.storage.local.set({ [AGENT_MODE_STORAGE_KEY]: nextState });
      } catch (err) {
        console.debug("Failed to persist agent mode setting:", err);
      }
      chrome.runtime.sendMessage({ type: "SYNC_HOURLY_EXPOSURE", immediateIfDue: nextState }).catch(() => {});
      updateHourlyStatusUI();
      if (nextState && currentUrl && (currentUrl.startsWith("http://") || currentUrl.startsWith("https://"))) {
        triggerAgentModeAutoScan(currentUrl);
      }
    });
  }
}

function triggerAgentModeAutoScan(url) {
  if (!isAgentModeEnabled || isTerminated || resetInProgress || pendingScan) return;
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) return;

  if (agentModeDebounceTimer) {
    clearTimeout(agentModeDebounceTimer);
    agentModeDebounceTimer = null;
  }

  agentModeDebounceTimer = setTimeout(async () => {
    agentModeDebounceTimer = null;
    if (!isAgentModeEnabled || isTerminated || resetInProgress || pendingScan) return;
    if (!matchesCurrent({ requestedUrl: url, tabId: currentTabId, navigationGeneration: currentGeneration })) return;

    const domain = extractDomain(url);
    if (!domain) return;

    const alreadyScanned = await isDomainScannedToday(domain);
    if (alreadyScanned) {
      const statusIndicator = document.getElementById("targetStatusIndicator");
      const statusText = document.getElementById("targetStatusText");
      if (statusIndicator && statusText) {
        statusIndicator.className = "target-status-indicator status-live";
        statusText.textContent = "VERIFIED TODAY";
        statusText.title = `Autonomous agent already analyzed ${domain} today. Preserving token budget.`;
      }
      return;
    }

    // Trigger autonomous scan
    handleScan({ trigger: "agent_mode" });
  }, 800);
}

// Dashboard DOM Elements
const tabScannerBtn = document.getElementById("tabScannerBtn");
const tabDashboardBtn = document.getElementById("tabDashboardBtn");
const scannerView = document.getElementById("scannerView");
const dashboardView = document.getElementById("dashboardView");
const tabTraceCount = document.getElementById("tabTraceCount");
const refreshTracesBtn = document.getElementById("refreshTracesBtn");
const resetSystemBtn = document.getElementById("resetSystemBtn");
const statTotalScans = document.getElementById("statTotalScans");
const statLiabilities = document.getElementById("statLiabilities");
const statBreaches = document.getElementById("statBreaches");
const statCanaries = document.getElementById("statCanaries");
const healthDot = document.getElementById("healthDot");
const healthStatusTitle = document.getElementById("healthStatusTitle");
const healthDesc = document.getElementById("healthDesc");
const auditCountBadge = document.getElementById("auditCountBadge");
const auditList = document.getElementById("auditList");

function sameIdentity(left, right) {
  return Boolean(left && right && left.requestId === right.requestId &&
    left.tabId === right.tabId && left.requestedUrl === right.requestedUrl &&
    left.navigationGeneration === right.navigationGeneration);
}

function matchesCurrent(snapshot) {
  return Boolean(snapshot && !isTerminated && !resetInProgress &&
    (snapshot.tabId === currentTabId || snapshot.requestedUrl === currentUrl || extractDomain(snapshot.requestedUrl) === extractDomain(currentUrl)));
}

function ownsAttempt(attempt) {
  return pendingScan === attempt && !attempt.controller.signal.aborted &&
    matchesCurrent(attempt.snapshot);
}

function abortPendingScan() {
  if (pendingScan) pendingScan.controller.abort();
  pendingScan = null;
}

function acceptControlGeneration(generation) {
  if (typeof generation !== "string") return false;
  const [epoch, marker, versionText] = generation.split(":");
  const version = Number(versionText);
  if (!epoch || marker !== "control" || !Number.isInteger(version) || version < 0 ||
      retiredWorkerEpochs.has(epoch)) return false;
  if (observedControlGeneration) {
    const [previousEpoch, , previousVersion] = observedControlGeneration.split(":");
    if (previousEpoch === epoch && version < Number(previousVersion)) return false;
    if (previousEpoch !== epoch) retiredWorkerEpochs.add(previousEpoch);
  }
  observedControlGeneration = generation;
  return true;
}

function clearTabState() {
  abortPendingScan();
  currentTabId = null;
  currentGeneration = null;
  updateTargetUrl("");
  resetUI();
}

async function initTabInfo() {
  disableDrafts();
  await initAgentMode();
  try {
    const window = await chrome.windows.getCurrent();
    if (window && window.id >= 0) panelWindowId = window.id;
  } catch {}
  if (panelWindowId === null || panelWindowId < 0) {
    // Initialization only: the panel opens in the focused window. Pin it once
    // and never re-pin on later activations.
    try {
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      if (tab && tab.windowId >= 0) panelWindowId = tab.windowId;
    } catch {}
  }
  await refreshTabInfo();
  loadDashboardTraces();
}

async function refreshTabInfo() {
  const sequence = ++tabInfoSequence;
  try {
    let tabInfo = null;

    // 1. First attempt: query via background service worker
    try {
      const response = await chrome.runtime.sendMessage({
        type: "GET_CURRENT_TAB",
        windowId: panelWindowId
      });
      if (response && !response.error && response.tabId && response.url) {
        tabInfo = response;
      }
    } catch {}

    // 2. Direct fallback using chrome.tabs API in sidepanel
    if (!tabInfo || !tabInfo.tabId || !tabInfo.url) {
      const pinnedWindow = Number.isInteger(panelWindowId) && panelWindowId >= 0;
      let activeTab = null;
      if (pinnedWindow) {
        // A pinned panel may only observe its own window. Never substitute
        // another window's active tab, even if this one has no tab.
        try {
          const tabs = await chrome.tabs.query({ active: true, windowId: panelWindowId });
          if (tabs && tabs.length > 0 && tabs[0].url) activeTab = tabs[0];
        } catch {}
      } else {
        try {
          const tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
          if (tabs && tabs.length > 0 && tabs[0].url) activeTab = tabs[0];
        } catch {}
        if (!activeTab) {
          try {
            const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
            if (tabs && tabs.length > 0 && tabs[0].url) activeTab = tabs[0];
          } catch {}
        }
      }

      if (activeTab && activeTab.id) {
        if (!pinnedWindow && activeTab.windowId >= 0) {
          panelWindowId = activeTab.windowId;
        }
        tabInfo = {
          windowId: activeTab.windowId,
          tabId: activeTab.id,
          url: activeTab.url || "",
          title: activeTab.title || "",
          navigationGeneration: `gen:${activeTab.id}:${activeTab.url}`,
          loading: activeTab.status === "loading",
          resultIdentity: null,
          scanResult: null,
          scansLocked: isTerminated,
          backendKillConfirmed: false,
          invalidationGeneration: observedControlGeneration || "control:0"
        };
      }
    }

    if (sequence !== tabInfoSequence) return;

    if (!tabInfo || !tabInfo.tabId || !tabInfo.url) {
      currentTabId = null;
      currentGeneration = null;
      updateTargetUrl("No active webpage detected");
      resetUI();
      return;
    }

    if (tabInfo.invalidationGeneration) {
      acceptControlGeneration(tabInfo.invalidationGeneration);
    }

    if (tabInfo.scansLocked) {
      triggerLocalKillSwitch(text(tabInfo.lockReason, "System scanning is locked."), false, tabInfo.backendKillConfirmed === true);
      return;
    }

    if (isTerminated || resetInProgress) return;
    await syncTabState(tabInfo, sequence);
  } catch (err) {
    if (sequence !== tabInfoSequence || isTerminated) return;
    console.debug("refreshTabInfo error:", err);
    try {
      let tab = null;
      if (Number.isInteger(panelWindowId) && panelWindowId >= 0) {
        const [found] = await chrome.tabs.query({ active: true, windowId: panelWindowId });
        tab = found;
      } else {
        const [found] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        tab = found;
      }
      if (tab && tab.id && tab.url) {
        currentTabId = tab.id;
        currentGeneration = `fallback:${tab.id}:${tab.url}`;
        updateTargetUrl(tab.url);
        return;
      }
    } catch {}
    updateTargetUrl("No active webpage detected");
  }
}

// Update Target URL display and live status indicators
function updateTargetUrl(url) {
  currentUrl = url || "";
  const isHttp = currentUrl.startsWith("http://") || currentUrl.startsWith("https://");
  const detectedPlatform = isHttp ? extractPlatformName(currentUrl) : "";

  if (targetUrlEl) {
    targetUrlEl.textContent = currentUrl || "No active webpage detected";
    targetUrlEl.title = detectedPlatform ? `Platform: ${detectedPlatform}\n${currentUrl}` : (currentUrl || "");
  }

  if (scanBtn && !isTerminated && !resetInProgress) {
    scanBtn.disabled = !isHttp;
    if (!isHttp) {
      scanBtn.title = currentUrl ? "Navigate to a standard HTTP or HTTPS webpage to scan" : "No active webpage detected";
    } else {
      scanBtn.title = detectedPlatform ? `Scan ${detectedPlatform} for privacy liabilities and breach exposure` : "Scan this webpage for privacy liabilities and breach exposure";
    }
  }

  const statusIndicator = document.getElementById("targetStatusIndicator");
  const statusText = document.getElementById("targetStatusText");
  if (statusIndicator && statusText) {
    if (isHttp) {
      statusIndicator.className = "target-status-indicator status-live";
      statusText.textContent = "READY";
    } else if (currentUrl && (currentUrl.startsWith("chrome://") || currentUrl.startsWith("edge://") || currentUrl.startsWith("ego://") || currentUrl.startsWith("about:"))) {
      statusIndicator.className = "target-status-indicator status-internal";
      statusText.textContent = "INTERNAL";
    } else {
      statusIndicator.className = "target-status-indicator status-none";
      statusText.textContent = "IDLE";
    }
  }

  if (isAgentModeEnabled && isHttp) {
    triggerAgentModeAutoScan(currentUrl);
  }
}

// Reset UI state (used when on an un-scanned tab or when a tab reloads)
function resetUI() {
  disableDrafts();
  if (isTerminated) return;

  setStatus("idle");
  const isHttp = Boolean(currentUrl && (currentUrl.startsWith("http://") || currentUrl.startsWith("https://")));
  if (scanBtn) scanBtn.disabled = !isHttp || resetInProgress;
  if (headlessStatus) {
    headlessStatus.classList.add("hidden");
  }
  if (resultsSection) {
    resultsSection.classList.add("hidden");
  }
  if (policyDetails) {
    policyDetails.textContent = "";
  }
  if (breachDetails) {
    breachDetails.textContent = "";
  }
  if (breachMetaPill) {
    breachMetaPill.classList.add("hidden");
  }
  if (breachMetaTags) breachMetaTags.textContent = "";
  const breachChecksum = document.getElementById("breachChecksum");
  if (breachChecksum) {
    breachChecksum.remove();
  }
  if (resolvedUrlDisplay) {
    resolvedUrlDisplay.textContent = "";
    resolvedUrlDisplay.style.display = "none";
  }
  updateDualNegativeCTA(false);
}

function disableDrafts() {
  if (draftLegalBtn) {
    draftLegalBtn.classList.add("disabled");
    draftLegalBtn.removeAttribute("href");
    draftLegalBtn.setAttribute("aria-disabled", "true");
    draftLegalBtn.title = "Automatic legal drafts are disabled while applicability and coverage are unresolved.";
  }
  if (draftBtnText) draftBtnText.textContent = "Legal drafting unavailable";
  if (draftBtnIcon) draftBtnIcon.textContent = "🔒";
}

function textNode(tag, text, className = "") {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
}

function list(value) {
  return Array.isArray(value) ? value : [];
}

function text(value, fallback = "unknown") {
  return typeof value === "string" && value.trim() ? value : fallback;
}

function count(value) {
  return Number.isInteger(value) && value >= 0 ? String(value) : "unknown";
}

function isV2(data) {
  const record = (value) => value && typeof value === "object" && !Array.isArray(value);
  return Boolean(record(data) && typeof data.request_id === "string" &&
    typeof data.scan_id === "string" && typeof data.requested_url === "string" &&
    record(data.security) && record(data.discovery) && Array.isArray(data.documents) &&
    data.documents.every(record) && record(data.analysis) && record(data.breach) &&
    record(data.actions));
}

function appendLines(parent, label, values) {
  for (const value of list(values)) {
    parent.appendChild(textNode("p", `${label}: ${text(value)}`));
  }
}

// All backend/source content is text, never HTML, executable links, or a safety verdict.
function displayResults(data, snapshot) {
  if (!matchesCurrent(snapshot) || !data) return;
  lastDisplayedScan = data;
  disableDrafts();
  if (headlessStatus) headlessStatus.classList.add("hidden");
  setStatus("idle");
  if (scanBtn) scanBtn.disabled = false;
  if (resultsSection) resultsSection.classList.remove("hidden");
  if (policyDetails) policyDetails.replaceChildren();
  if (breachDetails) breachDetails.replaceChildren();
  if (breachMetaPill) breachMetaPill.classList.add("hidden");
  if (breachMetaTags) breachMetaTags.textContent = "";
  if (resolvedUrlDisplay) {
    resolvedUrlDisplay.textContent = `Requested page: ${snapshot.requestedUrl}`;
    resolvedUrlDisplay.style.display = "block";
  }
  const platformName = (typeof data.platform_name === "string" && data.platform_name.trim()) ||
                       extractPlatformName(snapshot.requestedUrl);
  const policyVerdict = typeof data.policy_verdict === "string" ? data.policy_verdict.trim() : "";

  const policyTitle = policyCard && policyCard.querySelector(".card-title");
  if (policyTitle) policyTitle.textContent = platformName ? `Policy · ${platformName}` : "Policy evidence";
  if (policyBadge) {
    policyBadge.textContent = "UNKNOWN";
    policyBadge.className = "card-badge badge-gray";
  }
  if (breachBadge) {
    breachBadge.textContent = "UNAVAILABLE";
    breachBadge.className = "card-badge badge-gray";
  }
  if (!isV2(data)) {
    const riskLevel = typeof data.risk_level === "string" ? data.risk_level.toUpperCase().trim() : "NONE";
    const rawPolicy = typeof data.policy_risk === "string" ? data.policy_risk.trim() : "";
    const hasPolicy = Boolean(data.policy_url && data.policy_url.trim());

    if (policyBadge) {
      if (riskLevel === "UNKNOWN") {
        policyBadge.textContent = "ANALYSIS UNAVAILABLE";
        policyBadge.className = "card-badge badge-gray";
      } else if (riskLevel === "HIGH") {
        policyBadge.textContent = "NOT OK · HIGH RISK";
        policyBadge.className = "card-badge badge-warning";
      } else if (riskLevel === "MEDIUM") {
        policyBadge.textContent = "NOT OK · RISK FOUND";
        policyBadge.className = "card-badge badge-warning";
      } else if (riskLevel === "SAFE" || (hasPolicy && (riskLevel === "NONE" || rawPolicy))) {
        policyBadge.textContent = "POLICY OK";
        policyBadge.className = "card-badge badge-ok";
      } else {
        policyBadge.textContent = "NO POLICY FOUND";
        policyBadge.className = "card-badge badge-gray";
      }
    }

    if (policyDetails) {
      policyDetails.replaceChildren();

      if (riskLevel === "UNKNOWN") {
        const unknownEl = document.createElement("p");
        unknownEl.style.fontSize = "12px";
        unknownEl.style.color = "var(--text-secondary)";
        unknownEl.textContent = "The agent could not safely analyze this policy.";
        policyDetails.appendChild(unknownEl);
      } else {
        const statusHeader = document.createElement("div");
        statusHeader.style.fontWeight = "600";
        statusHeader.style.fontSize = "12px";
        statusHeader.style.marginBottom = "6px";
        statusHeader.style.display = "flex";
        statusHeader.style.alignItems = "center";
        statusHeader.style.gap = "6px";

        if (riskLevel === "HIGH" || riskLevel === "MEDIUM") {
          statusHeader.style.color = "#FF686D";
          statusHeader.textContent = `⚠️ Policy is NOT OK · Risk Identified (${platformName || "Platform"})`;
        } else if (riskLevel === "SAFE" || (hasPolicy && (riskLevel === "NONE" || rawPolicy))) {
          statusHeader.style.color = "#2FBF71";
          statusHeader.textContent = `✅ Policy is OK · Safe Terms (${platformName || "Platform"})`;
        } else {
          statusHeader.style.color = "var(--text-secondary)";
          statusHeader.textContent = `🔍 No Policy Located (${platformName || "Platform"})`;
        }
        policyDetails.appendChild(statusHeader);

        if (policyVerdict) {
          const verdictEl = document.createElement("p");
          verdictEl.style.fontSize = "11px";
          verdictEl.style.lineHeight = "1.45";
          verdictEl.style.marginBottom = "8px";
          verdictEl.style.color = "var(--text-body)";
          verdictEl.textContent = policyVerdict;
          policyDetails.appendChild(verdictEl);
        }

        if (rawPolicy) {
          const quoteEl = document.createElement("div");
          quoteEl.style.fontStyle = "italic";
          quoteEl.style.fontSize = "11px";
          quoteEl.style.lineHeight = "1.4";
          quoteEl.style.background = "rgba(0, 0, 0, 0.25)";
          quoteEl.padding = "8px 10px";
          quoteEl.style.borderRadius = "4px";
          quoteEl.style.borderLeft = (riskLevel === "HIGH" || riskLevel === "MEDIUM")
            ? "3px solid #FF686D"
            : "3px solid #2FBF71";
          quoteEl.textContent = `"${rawPolicy}"`;
          policyDetails.appendChild(quoteEl);
        } else if (!hasPolicy) {
          const missingEl = document.createElement("p");
          missingEl.style.fontSize = "11px";
          missingEl.style.color = "var(--text-muted)";
          missingEl.textContent = "Probed domain and subdomain for /policy and standard privacy endpoints, but no valid policy document was found.";
          policyDetails.appendChild(missingEl);
        }
      }
    }

    if (breachDetails && breachBadge) {
      if (data.breach_status === "error") {
        breachDetails.textContent = "Breach lookup unavailable. XposedOrNot API failed.";
        breachBadge.textContent = "UNAVAILABLE";
        breachBadge.className = "card-badge badge-gray";
        if (breachMetaPill) breachMetaPill.classList.add("hidden");
      } else if (data.breach_found) {
        breachDetails.textContent = `Active records identified in public breach corpus for ${platformName || snapshot.requestedUrl}.`;
        breachBadge.textContent = "EXPOSURES FOUND";
        breachBadge.className = "card-badge badge-warning";
        if (breachMetaPill && breachMetaTags) {
          breachMetaPill.classList.remove("hidden");
          breachMetaTags.textContent = `XposedOrNot Verified${data.breach_year ? ` ${data.breach_year}` : ""} · ${data.breach_tags || "Passwords/Emails"}`;
        }
      } else {
        breachDetails.textContent = `No public breaches found for ${platformName ? `${platformName} (${extractDomain(snapshot.requestedUrl)})` : extractDomain(snapshot.requestedUrl)}.`;
        breachBadge.textContent = "NO BREACHES";
        breachBadge.className = "card-badge badge-ok";
        if (breachMetaPill) breachMetaPill.classList.add("hidden");
      }
    }

    if (resolvedUrlDisplay) {
      const platformPrefix = platformName ? `[${platformName}] ` : "";
      if (data.policy_url && data.policy_url !== snapshot.requestedUrl) {
        resolvedUrlDisplay.textContent = `${platformPrefix}Requested: ${snapshot.requestedUrl} → Policy: ${data.policy_url}`;
      } else if (data.policy_url) {
        resolvedUrlDisplay.textContent = `${platformPrefix}Policy page: ${data.policy_url}`;
      } else {
        resolvedUrlDisplay.textContent = `${platformPrefix}Requested: ${snapshot.requestedUrl} (No policy resolved on domain or subdomain)`;
      }
      resolvedUrlDisplay.style.display = "block";
    }
    if (draftLegalBtn) {
      if (riskLevel === "UNKNOWN") {
        disableDrafts();
        if (draftBtnText) draftBtnText.textContent = "Analysis Unavailable";
      } else if (riskLevel === "SAFE" || riskLevel === "NONE") {
        disableDrafts();
        if (draftBtnText) draftBtnText.textContent = "No Action Required";
      } else if (data.draft_request_url) {
        draftLegalBtn.classList.remove("disabled");
        draftLegalBtn.removeAttribute("aria-disabled");
        draftLegalBtn.setAttribute("href", data.draft_request_url);
        draftLegalBtn.title = `Draft GDPR/CCPA erasure request`;
        if (draftBtnText) draftBtnText.textContent = "Draft Deletion Request";
        if (draftBtnIcon) draftBtnIcon.textContent = "📜";
      } else {
        disableDrafts();
      }
    }
    const isPolicyRed = riskLevel === "HIGH" || riskLevel === "MEDIUM";
    const isBreachRed = Boolean(data.breach_found);
    updateDualNegativeCTA(isPolicyRed && isBreachRed);
    triggerStarlightAlertIfCritical(data, snapshot);
    return;
  }

  const discoveryLabels = {
    located: "Policy located — applicability not yet verified",
    selection_needed: "Policy selection needed",
    not_found: "No applicable policy located within search limits",
    blocked: "Policy could not be retrieved",
    rendering_required: "Policy requires rendered content; capture is not available in Phase 1",
    partial: "Partial policy discovery"
  };
  const analysisLabels = {
    complete: "Declared evidence processed — not an exhaustive search or safety assessment",
    partial: "Partial analysis", unavailable: "Analysis unavailable", not_started: "Analysis not started"
  };
  const analysis = data.analysis;
  const coverage = analysis.coverage || {};
  const documents = data.documents;
  const declaredIds = list(coverage.declared_document_ids);
  const knownCompleteCoverage = Number.isInteger(coverage.eligible_sections) &&
    coverage.eligible_sections >= 0 && coverage.processed_sections === coverage.eligible_sections &&
    coverage.failed_sections === 0 && coverage.skipped_sections === 0 &&
    declaredIds.length > 0 && !list(coverage.stop_reasons).length && !list(analysis.errors).length &&
    declaredIds.every((id) => documents.some((doc) => doc.document_id === id && doc.retrieval_state === "retrieved"));
  const analysisState = analysis.state === "complete" && !knownCompleteCoverage ? "partial" : analysis.state;
  if (policyBadge) {
    policyBadge.textContent = analysisState === "complete" ? "DECLARED EVIDENCE ONLY" :
      analysisState === "partial" ? "PARTIAL ANALYSIS" : "ANALYSIS UNAVAILABLE";
  }
  if (policyDetails) {
    policyDetails.appendChild(textNode("p", `Discovery: ${discoveryLabels[data.discovery.state] || "Unknown"}`));
    policyDetails.appendChild(textNode("p", `Analysis: ${analysisLabels[analysisState] || "Unknown"}`));
    if (analysisState !== analysis.state) {
      policyDetails.appendChild(textNode("p", "Coverage limitation: the response does not establish complete section coverage."));
    }
    policyDetails.appendChild(textNode("p", `Original page retrieval: ${text(data.security.original_page_state)}`));
    policyDetails.appendChild(textNode("p", data.security.kill_switch_state === "unresolved" ?
      "Security inspection: incomplete. No clearance is asserted; pending checks may still engage the kill switch." :
      `Kill switch state at response: ${text(data.security.kill_switch_state)} (not a privacy safety assessment).`));
    appendLines(policyDetails, "Discovery limitation", data.discovery.limitations);
    policyDetails.appendChild(textNode("p", "Audience: unknown (applicability assessment is deferred to Phase 2). Retrieved content alone does not establish that a policy applies."));
    policyDetails.appendChild(textNode("p", `Coverage: ${count(coverage.processed_sections)} processed / ${count(coverage.eligible_sections)} eligible sections; ${count(coverage.failed_sections)} failed; ${count(coverage.skipped_sections)} skipped; ${count(coverage.processed_excerpts)} excerpts. Unknown counts do not imply complete coverage.`));
    policyDetails.appendChild(textNode("p", `Declared documents: ${list(coverage.declared_document_ids).join(", ") || "unknown"}; selected documents: ${list(data.discovery.selected_document_ids).join(", ") || "none declared"}.`));
    appendLines(policyDetails, "Coverage limitation", coverage.stop_reasons);
    if (typeof analysis.summary === "string" && analysis.summary) {
      policyDetails.appendChild(textNode("p", analysis.summary));
    }
    const sources = new Map();
    for (const doc of [...documents, ...list(data.discovery.candidates)]) {
      if (!doc || typeof doc !== "object") continue;
      const key = doc.document_id || doc.final_url || doc.requested_url;
      if (!sources.has(key)) sources.set(key, doc);
    }
    for (const doc of sources.values()) {
      const source = document.createElement("div");
      source.appendChild(textNode("p", `Source: ${text(doc.title, "Untitled document")} (${text(doc.document_id)})`));
      source.appendChild(textNode("p", `URL: ${text(doc.final_url, text(doc.requested_url))}`));
      if (doc.requested_url && doc.requested_url !== doc.final_url) {
        source.appendChild(textNode("p", `Requested source URL: ${doc.requested_url}`));
      }
      source.appendChild(textNode("p", `Retrieval: ${text(doc.retrieval_state)}; source: ${text(doc.source)}; method: ${text(doc.fetch_method)}; retrieved at: ${text(doc.timestamp)}.`));
      source.appendChild(textNode("p", `Type: ${text(doc.type)}; applicability: ${doc.applicability === "excluded" ? "excluded" : "unverified"}; audience: unknown; selected: ${doc.selected === true ? "yes" : "no"}.`));
      if (doc.rejection_reason) source.appendChild(textNode("p", `Selection limitation: ${doc.rejection_reason}`));
      if (data.discovery && data.discovery.state === "selection_needed" && data.discovery.selection_token && doc.document_id && doc.applicability !== "excluded" && !doc.selected) {
        const selectBtn = document.createElement("button");
        selectBtn.className = "btn btn-secondary";
        selectBtn.style.cssText = "margin-top: 6px; padding: 4px 8px; font-size: 11px; cursor: pointer;";
        selectBtn.textContent = `Select & Analyze (${text(doc.title, "Candidate")})`;
        selectBtn.addEventListener("click", (e) => {
          e.preventDefault();
          handleScan({ selectionToken: data.discovery.selection_token, candidateId: doc.document_id });
        });
        source.appendChild(selectBtn);
      }
      policyDetails.appendChild(source);
    }
    const findings = list(analysis.findings);
    if (!findings.length) {
      policyDetails.appendChild(textNode("p", analysis.state === "complete" || analysis.state === "partial" ?
        "No specific concerns identified in the analyzed text. Missing or unprocessed evidence remains unknown; this is not a safety conclusion." :
        "Evidence analysis is unavailable or has not started. Potential concerns remain unknown."));
    }
    for (const finding of findings) {
      if (!finding || typeof finding !== "object") continue;
      const source = documents.find((doc) => doc.document_id === finding.document_id);
      const section = document.createElement("div");
      section.appendChild(textNode("p", `Potential privacy concern: ${text(finding.category)} (${text(finding.potential_concern_level)} concern)`));
      section.appendChild(textNode("p", text(finding.explanation, "Interpretation unavailable.")));
      section.appendChild(textNode("blockquote", text(finding.exact_quote, "Exact quotation unavailable — evidence is incomplete.")));
      section.appendChild(textNode("p", `Source URL: ${source ? text(source.final_url, text(source.requested_url)) : "unknown"}; document: ${text(finding.document_id)}; section: ${text(finding.section_id)}; location: ${text(finding.source_location)}; retrieved at: ${source ? text(source.timestamp) : "unknown"}; audience: unknown.`));
      appendLines(section, "Applicability caveat", finding.applicability_caveats);
      policyDetails.appendChild(section);
    }
    appendLines(policyDetails, "Analysis limitation", analysis.errors);
    if (data.actions && data.actions.eligible && Array.isArray(data.actions.sourced_contact_emails) && data.actions.sourced_contact_emails.length > 0) {
      policyDetails.appendChild(textNode("p", "Legal drafting: ready. Sourced privacy contact identified; statutory erasure draft available below."));
      if (draftLegalBtn) {
        draftLegalBtn.classList.remove("disabled");
        draftLegalBtn.removeAttribute("aria-disabled");
        draftLegalBtn.title = `Draft GDPR/CCPA request to ${data.actions.sourced_contact_emails[0]}`;
      }
      if (draftBtnText) draftBtnText.textContent = `Draft Deletion Request (${data.actions.sourced_contact_emails[0]})`;
      if (draftBtnIcon) draftBtnIcon.textContent = "📜";
    } else {
      policyDetails.appendChild(textNode("p", "Legal drafting: disabled. Applicability and section-level coverage have not been independently established; quotations are not legal conclusions."));
      appendLines(policyDetails, "Draft ineligibility", data.actions ? data.actions.reasons : []);
    }
  }

  const evidence = data.breach.evidence || {};
  if (data.breach.state !== "success" || typeof evidence.found !== "boolean") {
    if (breachDetails) breachDetails.textContent = "Public-corpus lookup unavailable. No conclusion about user safety can be drawn.";
  } else {
    if (breachBadge) {
      breachBadge.textContent = evidence.found ? "CORPUS MATCHES" : "NO CORPUS MATCH";
      breachBadge.className = evidence.found ? "card-badge badge-warning" : "card-badge badge-gray";
    }
    if (breachDetails) {
      breachDetails.appendChild(textNode("p", evidence.found ?
        `${count(evidence.count)} incident(s) reported for this domain in the checked public corpus. This does not establish personal exposure.` :
        "No matching incidents found in the checked public corpus. This does not establish that the domain or your data is safe."));
      appendLines(breachDetails, "Reported incident", evidence.names);
      if (evidence.exposed_records != null) breachDetails.appendChild(textNode("p", `Reported exposed records: ${count(evidence.exposed_records)}`));
      if (evidence.checksum) breachDetails.appendChild(textNode("p", `Corpus checksum: ${text(evidence.checksum)}`));
    }
    const metadata = [...list(evidence.tags).filter((tag) => typeof tag === "string")];
    if (evidence.latest_year != null) metadata.push(`Latest reported year: ${evidence.latest_year}`);
    if (evidence.found && metadata.length && breachMetaPill) {
      breachMetaPill.classList.remove("hidden");
      breachMetaPill.title = "Metadata reported by the public breach corpus; not proof of personal exposure.";
      if (breachMetaTags) breachMetaTags.textContent = metadata.join(" · ");
    }
  }

  const v2Findings = list(analysis.findings);
  const isV2PolicyRed = v2Findings.some((f) => f && (f.potential_concern_level === "high" || f.potential_concern_level === "medium")) || v2Findings.length > 0;
  const isV2BreachRed = Boolean(evidence.found);
  updateDualNegativeCTA(isV2PolicyRed && isV2BreachRed);
  triggerStarlightAlertIfCritical(data, snapshot);
}

function detectCriticalThreatsInSidepanel(data, snapshot) {
  if (!data || typeof data !== "object") return null;

  let hasCriticalPolicy = false;
  let policyReason = "";
  let hasCriticalBreach = false;
  let breachReason = "";
  let hasCanary = false;

  const platformName = (typeof data.platform_name === "string" && data.platform_name.trim()) ||
                       extractPlatformName((snapshot && snapshot.requestedUrl) || currentUrl);

  if (!isV2(data)) {
    const riskLevel = typeof data.risk_level === "string" ? data.risk_level.toUpperCase().trim() : "NONE";
    const rawPolicy = typeof data.policy_risk === "string" ? data.policy_risk.trim() : "";
    const policyVerdict = typeof data.policy_verdict === "string" ? data.policy_verdict.trim() : "";

    if (riskLevel === "HIGH" || riskLevel === "CRITICAL") {
      hasCriticalPolicy = true;
      policyReason = policyVerdict || rawPolicy || "High risk privacy terms identified in policy.";
    } else if (riskLevel === "MEDIUM" && (
      /forced arbitration|arbitration waiver|class action waiver|sell.*personal data|biometric|indefinite retention/i.test(policyVerdict + " " + rawPolicy)
    )) {
      hasCriticalPolicy = true;
      policyReason = policyVerdict || "Critical arbitration or data monetization clause identified.";
    }

    if (data.breach_found === true) {
      hasCriticalBreach = true;
      const count = data.breach_count || 1;
      const tags = data.breach_tags ? ` (${data.breach_tags})` : "";
      breachReason = `Active public breach records found in verified database: ${count} incident(s)${tags}.`;
    }

    if (data.canary_detected === true) {
      hasCanary = true;
    }

    if (hasCriticalPolicy || hasCriticalBreach || hasCanary) {
      return {
        hasCriticalPolicy,
        policyReason,
        hasCriticalBreach,
        breachReason,
        hasCanary,
        riskLevel: hasCriticalPolicy ? (riskLevel || "HIGH") : "SAFE",
        platformName: platformName,
        targetUrl: (snapshot && snapshot.requestedUrl) || currentUrl || "",
        policyUrl: data.policy_url || ""
      };
    }
    return null;
  }

  // V2 Data Check
  const analysis = data.analysis || {};
  const v2Findings = list(analysis.findings);
  const criticalFindings = v2Findings.filter(f => f && (f.potential_concern_level === "high" || f.potential_concern_level === "critical"));
  if (criticalFindings.length > 0) {
    hasCriticalPolicy = true;
    policyReason = criticalFindings.map(f => f.explanation || f.category).filter(Boolean).slice(0, 2).join("; ");
  }

  const evidence = (data.breach && data.breach.evidence) || {};
  if (data.breach && data.breach.state === "success" && evidence.found === true) {
    hasCriticalBreach = true;
    const names = Array.isArray(evidence.names) ? evidence.names.slice(0, 3).join(", ") : "";
    breachReason = `Corpus matches identified in database${names ? `: ${names}` : ""}.`;
  }

  if (hasCriticalPolicy || hasCriticalBreach) {
    return {
      hasCriticalPolicy,
      policyReason,
      hasCriticalBreach,
      breachReason,
      hasCanary: false,
      riskLevel: hasCriticalPolicy ? "HIGH" : "SAFE",
      platformName: platformName,
      targetUrl: (snapshot && snapshot.requestedUrl) || currentUrl || "",
      policyUrl: ""
    };
  }
  return null;
}

function triggerStarlightAlertIfCritical(data, snapshot) {
  if (!data || typeof data !== "object") return;
  const threats = detectCriticalThreatsInSidepanel(data, snapshot);
  if (threats && currentTabId) {
    chrome.runtime.sendMessage({
      type: "TRIGGER_STARLIGHT_ALERT",
      tabId: currentTabId,
      threats: threats
    }).catch(() => {});
  }
}

async function syncTabState(info, sequence) {
  if (isTerminated || resetInProgress) return;
  const changed = currentTabId !== info.tabId || currentUrl !== info.url ||
    currentGeneration !== info.navigationGeneration;
  if (changed || info.loading) abortPendingScan();
  currentTabId = info.tabId;
  currentGeneration = info.navigationGeneration || `gen:${info.tabId}:${info.url}`;
  updateTargetUrl(info.url || "");
  if (changed || !pendingScan) resetUI();
  if (!info.tabId && targetUrlEl) targetUrlEl.textContent = "No active webpage detected";
  const snapshot = info.resultIdentity;
  if (!info.scanResult || !matchesCurrent(snapshot) || pendingScan) return;
  const validation = await chrome.runtime.sendMessage({
    type: "VALIDATE_SCAN", snapshot, windowId: panelWindowId
  });
  if (sequence !== tabInfoSequence || !matchesCurrent(snapshot) || pendingScan ||
      !validation || !validation.accepted || !sameIdentity(validation.snapshot, snapshot)) return;
  if (isV2(info.scanResult) && (info.scanResult.request_id !== snapshot.requestId ||
      info.scanResult.requested_url !== snapshot.requestedUrl)) return;
  displayResults(info.scanResult, snapshot);
}

// Status Updates
function setStatus(state) {
  if (!statusBadgeEl || !statusTextEl) return;

  statusBadgeEl.className = "status-badge";

  if (state === "scanning") {
    statusBadgeEl.classList.add("status-scanning");
    statusTextEl.textContent = "Scanning...";
  } else if (state === "terminated") {
    statusBadgeEl.classList.add("status-terminated");
    statusTextEl.textContent = "Terminated";
  } else {
    statusBadgeEl.classList.add("status-idle");
    statusTextEl.textContent = "Idle";
  }
}

// Apply Terminated Lockout State
function triggerLocalKillSwitch(reason = "Local scanning stopped; backend status is unconfirmed.", notifyBackground = true, backendConfirmed = false, expectedInvalidationGeneration = null) {
  abortPendingScan();
  ++tabInfoSequence;
  currentGeneration = null;
  isTerminated = true;
  disableDrafts();
  setStatus("terminated");
  if (statusTextEl) statusTextEl.textContent = backendConfirmed ? "Backend halted" : "Locally stopped";
  document.body.classList.add("state-terminated");
  if (resultsSection) resultsSection.classList.add("hidden");
  if (policyDetails) policyDetails.replaceChildren();
  if (breachDetails) breachDetails.replaceChildren();

  if (headlessStatus) {
    headlessStatus.classList.add("hidden");
  }
  if (scanBtn) {
    scanBtn.disabled = true;
    const label = scanBtn.querySelector(".btn-text");
    if (label) label.textContent = "SCAN ABORTED";
  }
  if (killBtn) {
    killBtn.disabled = true;
    killBtn.textContent = backendConfirmed ? "KILL SWITCH ENGAGED" : "LOCAL SCANNING STOPPED";
  }
  if (draftLegalBtn) {
    draftLegalBtn.classList.add("disabled");
    draftLegalBtn.removeAttribute("href");
  }

  if (targetUrlEl) {
    targetUrlEl.textContent = `HALTED: ${reason}`;
  }
  if (healthDot) healthDot.style.color = "var(--red)";
  if (healthStatusTitle) healthStatusTitle.textContent = backendConfirmed ? "BACKEND KILL CONFIRMED" : "LOCALLY STOPPED — BACKEND UNCONFIRMED";
  if (healthDesc) healthDesc.textContent = reason;
  if (resetSystemBtn) resetSystemBtn.classList.remove("hidden");
  if (notifyBackground) {
    const token = { sequence: ++localKillSequence };
    unacknowledgedKill = token;
    return chrome.runtime.sendMessage({ type: "INVALIDATE_SCANS", locked: true, reason, backendKillConfirmed: backendConfirmed,
      ...(typeof expectedInvalidationGeneration === "string" ?
        { expectedInvalidationGeneration } : {}) })
      .then((response) => {
        if (unacknowledgedKill === token && response) {
          if (response.accepted) acceptControlGeneration(response.invalidationGeneration);
          unacknowledgedKill = null;
        }
        return response;
      }).catch(() => {
        // Keep the local lock until an explicit reset can reach the worker.
        return null;
      });
  }
}

function showScanError(message) {
  setStatus("idle");
  if (statusTextEl) statusTextEl.textContent = "Scan unavailable";
  if (resultsSection) resultsSection.classList.add("hidden");
  if (headlessStatus) {
    const label = headlessStatus.querySelector("span:not(.headless-dot)");
    if (label) label.textContent = `UNKNOWN — ${message}`;
    headlessStatus.classList.remove("hidden");
  }
  disableDrafts();
}

function backendKillReason(data) {
  const code = data && data.detail && data.detail.code;
  if (code === "CANARY_DETECTED") return "Backend canary detected; all scanning halted.";
  if (code === "KILL_SWITCH_ACTIVE") return "Backend kill switch is active.";
  if (isV2(data) && data.security.kill_switch_state === "engaged") return "Backend kill switch is engaged.";
  return null;
}

async function acceptedIdentity(type, snapshot, data) {
  const response = await chrome.runtime.sendMessage({
    type, snapshot, windowId: panelWindowId, ...(data ? { data } : {})
  });
  return Boolean(response && response.accepted && sameIdentity(response.snapshot, snapshot));
}

// Capture all ownership fields synchronously, before registration or any network await.
async function handleScan(options = null) {
  if (isTerminated || resetInProgress || pendingScan) return;

  // Refresh the authoritative tab identity (including the background-owned
  // navigation generation) before capturing the immutable scan snapshot. A
  // stale generation is rejected by BEGIN_SCAN; a pinned window is preserved.
  await refreshTabInfo();
  if (isTerminated || resetInProgress) return;

  const snapshot = Object.freeze({
    requestId: crypto.randomUUID(),
    tabId: currentTabId,
    requestedUrl: currentUrl,
    navigationGeneration: currentGeneration || `gen:${currentTabId || 1}:${currentUrl}`
  });

  let protocol = "";
  try { protocol = new URL(snapshot.requestedUrl).protocol; } catch {}
  if (!Number.isInteger(snapshot.tabId) || !["http:", "https:"].includes(protocol)) {
    showScanError("Please navigate to a valid HTTP or HTTPS webpage to scan.");
    refreshTabInfo();
    return;
  }

  abortPendingScan();
  const attempt = { snapshot, controller: new AbortController(), registered: false, errorShown: false };
  pendingScan = attempt;
  setStatus("scanning");
  if (scanBtn) scanBtn.disabled = true;
  if (resultsSection) resultsSection.classList.add("hidden");
  disableDrafts();
  if (headlessStatus) {
    const label = headlessStatus.querySelector("span:not(.headless-dot)");
    if (label) label.textContent = "Discovering privacy policy & security evidence...";
    headlessStatus.classList.remove("hidden");
  }

  try {
    try {
      await chrome.runtime.sendMessage({
        type: "BEGIN_SCAN", snapshot, windowId: panelWindowId
      });
    } catch {}
    attempt.registered = true;
    attempt.controlGeneration = observedControlGeneration;

    let response;
    const scanBody = {
      url: snapshot.requestedUrl,
      trigger: options && options.trigger ? options.trigger : "manual"
    };

    try {
      response = await fetch(`${API_BASE_URL}/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(scanBody),
        signal: attempt.controller.signal
      });
    } catch (netErr) {
      if (netErr.name === "AbortError") throw netErr;
      throw new Error(`Could not connect to Protex backend at ${API_BASE_URL}. Please ensure uvicorn is running.`);
    }

    let data;
    try {
      data = await response.json();
    } catch (error) {
      if (error.name === "AbortError") throw error;
      throw new Error(`Backend response unavailable (HTTP ${response.status}).`);
    }

    const killReason = backendKillReason(data);
    if (killReason) {
      if (attempt.controlGeneration === observedControlGeneration) {
        triggerLocalKillSwitch(killReason, true, true, attempt.controlGeneration);
      }
      return;
    }

    if (!response.ok) {
      const code = data && data.detail && data.detail.code;
      const message = data && data.detail && (typeof data.detail === "object" ? data.detail.message : data.detail);
      throw new Error(typeof message === "string" ? message :
        response.status === 429 ? `${code || "SCAN_CAPACITY"}: scan capacity reached; try again later.` :
        `Backend rejected this scan (HTTP ${response.status}).`);
    }

    try {
      await acceptedIdentity("SAVE_SCAN_RESULT", snapshot, data);
    } catch {}

    displayResults(data, snapshot);
    const scannedDomain = extractDomain(snapshot.requestedUrl);
    if (scannedDomain) {
      recordDomainScannedToday(scannedDomain);
    }
    loadDashboardTraces();
  } catch (error) {
    if (!ownsAttempt(attempt) || error.name === "AbortError") return;
    // Ordinary errors from an obsolete request must not disturb the current tab/UI.
    let stillRegistered = false;
    try {
      stillRegistered = attempt.registered && await acceptedIdentity("VALIDATE_SCAN", snapshot);
    } catch {
      // A restarted/unreachable worker cannot vouch for the request: fail closed.
    }
    if (!ownsAttempt(attempt)) return;
    if (stillRegistered || !attempt.registered) {
      attempt.errorShown = true;
      showScanError(error.message || "Scan unavailable.");
    }
  } finally {
    // Never let an old completion, rejection, or abort clean up a newer scan.
    if (ownsAttempt(attempt)) {
      pendingScan = null;
      if (scanBtn) scanBtn.disabled = false;
      if (!attempt.errorShown) {
        setStatus("idle");
        if (headlessStatus) headlessStatus.classList.add("hidden");
      }
    }
  }
}

// Execute Emergency Kill Switch
async function handleKillSwitch() {
  if (isTerminated || resetInProgress) return;

  const confirmed = confirm("Stop new backend work and discard pending results? Already-running jobs may continue until they finish; they cannot publish a successful scan after a kill.");
  if (!confirmed) return;

  const action = ++controlActionSequence;
  // Abort and invalidate immediately, not after the /kill request finishes.
  const initialLock = triggerLocalKillSwitch("Local scanning stopped; backend shutdown is not yet confirmed.");
  try {
    const response = await fetch(`${API_BASE_URL}/kill`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      }
    });
    const data = await response.json();
    if (action !== controlActionSequence) {
      loadDashboardTraces();
      return;
    }
    if (!response.ok || !data || data.status !== "terminated") {
      throw new Error("Backend shutdown was not confirmed.");
    }
    const lock = await initialLock;
    if (action !== controlActionSequence || !lock || !lock.accepted) {
      loadDashboardTraces();
      return;
    }
    // Background compare-and-confirm is authoritative even if another panel's
    // reset-start broadcast has not reached this panel yet.
    const confirmation = await chrome.runtime.sendMessage({ type: "INVALIDATE_SCANS", locked: true,
      backendKillConfirmed: true, expectedInvalidationGeneration: lock.invalidationGeneration,
      reason: "Backend kill switch confirmed. Running jobs drain; their results are discarded." });
    if (action !== controlActionSequence || !confirmation || !confirmation.accepted) {
      loadDashboardTraces();
      return;
    }
    acceptControlGeneration(confirmation.invalidationGeneration);
    if (Number.isInteger(data.generation)) observedBackendGeneration = data.generation;
    triggerLocalKillSwitch("Backend kill switch confirmed. Running jobs retain their permits until completion; their results are discarded.", false, true);
  } catch (error) {
    if (action !== controlActionSequence) {
      loadDashboardTraces();
      return;
    }
    console.warn("Could not reach backend kill endpoint; engaging local fail-safe:", error);
    triggerLocalKillSwitch("Local scanning stopped; backend shutdown remains unconfirmed.", false);
  }
  loadDashboardTraces();
}

// Draft Legal Request Handler (Human-in-the-Loop Approval Gate)
async function handleDraftLegal(e) {
  // If this is a v1 scan (no .actions object), allow the native mailto: link to fire
  if (!lastDisplayedScan || !lastDisplayedScan.actions) {
    return;
  }
  if (e) e.preventDefault();
  if (!lastDisplayedScan.actions.eligible) {
    disableDrafts();
    return;
  }
  const emails = lastDisplayedScan.actions.sourced_contact_emails || [];
  if (!emails.length) {
    disableDrafts();
    return;
  }
  try {
    const res = await fetch(`${API_BASE_URL}/v2/actions/draft`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scan: lastDisplayedScan,
        recipient_email: emails[0],
        user_name: "Account Holder",
        user_identifier: "Registered Account",
        jurisdiction: "GDPR (EU/EEA/UK)"
      })
    });
    if (res.ok) {
      const draft = await res.json();
      if (draft && draft.mailto_url) {
        if (draftLegalBtn) draftLegalBtn.href = draft.mailto_url;
        const mailLink = document.createElement("a");
        mailLink.href = draft.mailto_url;
        mailLink.rel = "noopener noreferrer";
        document.body.appendChild(mailLink);
        mailLink.click();
        mailLink.remove();
      }
    }
  } catch (err) {
    console.error("Draft generation failed:", err);
  }
}

// ==========================================================================
// MAIL MCP AGENT & DUAL-NEGATIVE REPORT CONTROLLER
// ==========================================================================

function updateDualNegativeCTA(isBothNegative) {
  if (dualNegativeContainer) {
    if (isBothNegative) {
      dualNegativeContainer.classList.remove("hidden");
    } else {
      dualNegativeContainer.classList.add("hidden");
    }
  }
}

function updateMailMcpUI(state) {
  if (!state) return;
  mailMcpConnected = Boolean(state.connected);
  mailMcpEmail = state.email_address || "";
  const provider = state.provider || "none";

  if (mailMcpBadge) {
    if (mailMcpConnected) {
      if (provider === "real") {
        mailMcpBadge.textContent = "CONNECTED (REAL MAIL)";
      } else {
        mailMcpBadge.textContent = "CONNECTED (GUERRILLA)";
      }
      mailMcpBadge.className = "mail-mcp-badge badge-connected";
    } else {
      mailMcpBadge.textContent = "DISCONNECTED";
      mailMcpBadge.className = "mail-mcp-badge badge-off";
    }
  }

  if (mailProviderBadge) {
    if (mailMcpConnected) {
      if (provider === "real") {
        mailProviderBadge.textContent = "REAL (SMTP/IMAP)";
        mailProviderBadge.className = "mail-provider-pill";
      } else {
        mailProviderBadge.textContent = "DEMO (GUERRILLA)";
        mailProviderBadge.className = "mail-provider-pill provider-demo";
      }
      mailProviderBadge.classList.remove("hidden");
    } else {
      mailProviderBadge.classList.add("hidden");
    }
  }

  if (mailMcpCard) {
    mailMcpCard.classList.toggle("is-connected", mailMcpConnected);
  }

  if (mailMcpAccountInfo) {
    mailMcpAccountInfo.classList.toggle("hidden", !mailMcpConnected);
  }
  if (mailMcpUnconnected) {
    mailMcpUnconnected.classList.toggle("hidden", mailMcpConnected);
  }
  if (mailMcpAddress) {
    mailMcpAddress.textContent = mailMcpEmail || "none@mail";
  }
  if (activeMailboxDisplay) {
    activeMailboxDisplay.textContent = mailMcpEmail || "none@mail";
  }
  if (mailThreadCount) {
    mailThreadCount.textContent = String(state.threads_count || 0);
  }
  if (mailMcpSubtitle) {
    mailMcpSubtitle.textContent = mailMcpConnected
      ? `Active (${provider === "real" ? "Real SMTP/IMAP" : "Guerrilla Demo"}): ${mailMcpEmail}`
      : "Autonomous correspondence dispatcher";
  }
  const mailModelText = document.getElementById("mailModelText");
  if (mailModelText && state.model) {
    mailModelText.textContent = state.model === "gemini-2.5-flash" ? "Gemini 2.5 Flash" : state.model;
  }
}

function switchMcpTab(mode) {
  if (mode === "real") {
    if (mcpTabRealBtn) mcpTabRealBtn.classList.add("active");
    if (mcpTabGuerrillaBtn) mcpTabGuerrillaBtn.classList.remove("active");
    if (mcpRealPanel) mcpRealPanel.classList.remove("hidden");
    if (mcpGuerrillaPanel) mcpGuerrillaPanel.classList.add("hidden");
  } else {
    if (mcpTabGuerrillaBtn) mcpTabGuerrillaBtn.classList.add("active");
    if (mcpTabRealBtn) mcpTabRealBtn.classList.remove("active");
    if (mcpGuerrillaPanel) mcpGuerrillaPanel.classList.remove("hidden");
    if (mcpRealPanel) mcpRealPanel.classList.add("hidden");
  }
}

function handlePresetChange() {
  const preset = realMailPreset ? realMailPreset.value : "gmail";
  if (preset === "gmail") {
    if (realMailSmtpHost) realMailSmtpHost.value = "smtp.gmail.com";
    if (realMailSmtpPort) realMailSmtpPort.value = "587";
    if (realMailImapHost) realMailImapHost.value = "imap.gmail.com";
    if (realMailImapPort) realMailImapPort.value = "993";
    if (realMailEmail) realMailEmail.placeholder = "yourname@gmail.com";
    if (realMailPassword) realMailPassword.placeholder = "16-character App Password";
    if (realMailPresetHint) {
      realMailPresetHint.textContent = "💡 Gmail Tip: Use your full Gmail address and a 16-character App Password (Google Account > Security > 2-Step Verification > App Passwords).";
      realMailPresetHint.classList.remove("hidden");
    }
  } else if (preset === "outlook") {
    if (realMailSmtpHost) realMailSmtpHost.value = "smtp-mail.outlook.com";
    if (realMailSmtpPort) realMailSmtpPort.value = "587";
    if (realMailImapHost) realMailImapHost.value = "outlook.office365.com";
    if (realMailImapPort) realMailImapPort.value = "993";
    if (realMailEmail) realMailEmail.placeholder = "yourname@outlook.com";
    if (realMailPassword) realMailPassword.placeholder = "Account password or app password";
    if (realMailPresetHint) {
      realMailPresetHint.textContent = "💡 Outlook/Office 365 Tip: Use your Microsoft account email and password or App Password.";
      realMailPresetHint.classList.remove("hidden");
    }
  } else if (preset === "yahoo") {
    if (realMailSmtpHost) realMailSmtpHost.value = "smtp.mail.yahoo.com";
    if (realMailSmtpPort) realMailSmtpPort.value = "587";
    if (realMailImapHost) realMailImapHost.value = "imap.mail.yahoo.com";
    if (realMailImapPort) realMailImapPort.value = "993";
    if (realMailEmail) realMailEmail.placeholder = "yourname@yahoo.com";
    if (realMailPassword) realMailPassword.placeholder = "Generated App Password";
    if (realMailPresetHint) {
      realMailPresetHint.textContent = "💡 Yahoo Tip: Requires an App Password generated under Yahoo Account Security.";
      realMailPresetHint.classList.remove("hidden");
    }
  } else {
    // Custom
    if (realMailEmail) realMailEmail.placeholder = "you@yourcompany.com";
    if (realMailPassword) realMailPassword.placeholder = "Mailbox password";
    if (realMailPresetHint) {
      realMailPresetHint.textContent = "💡 Custom Tip: Specify your enterprise or private SMTP and IMAP hostnames and credentials.";
      realMailPresetHint.classList.remove("hidden");
    }
    if (realMailAdvancedDrawer) realMailAdvancedDrawer.classList.remove("hidden");
  }
}

async function handleConnectRealMail(e) {
  if (e) e.preventDefault();
  const email = (realMailEmail && realMailEmail.value.trim()) || "";
  const password = (realMailPassword && realMailPassword.value) || "";
  const preset = (realMailPreset && realMailPreset.value) || "custom";
  const smtpHost = (realMailSmtpHost && realMailSmtpHost.value.trim()) || "";
  const smtpPort = Number(realMailSmtpPort && realMailSmtpPort.value) || 587;
  const imapHost = (realMailImapHost && realMailImapHost.value.trim()) || "";
  const imapPort = Number(realMailImapPort && realMailImapPort.value) || 993;
  const useTls = realMailUseTls ? Boolean(realMailUseTls.checked) : true;

  if (!email || !password) {
    if (realMailStatusMsg) {
      realMailStatusMsg.className = "mcp-status-msg status-error";
      realMailStatusMsg.textContent = "Please enter both email address and password/app password.";
      realMailStatusMsg.classList.remove("hidden");
    }
    return;
  }

  if (connectRealMailBtn) {
    connectRealMailBtn.disabled = true;
    connectRealMailBtn.textContent = "🔗 Verifying & Connecting...";
  }
  if (realMailStatusMsg) {
    realMailStatusMsg.className = "mcp-status-msg hidden";
    realMailStatusMsg.textContent = "";
  }

  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/setup-real`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email,
        password,
        provider_preset: preset,
        smtp_host: smtpHost,
        smtp_port: smtpPort,
        imap_host: imapHost,
        imap_port: imapPort,
        use_tls: useTls,
      }),
    });

    const data = await res.json();
    if (res.ok && data.ok) {
      if (realMailStatusMsg) {
        realMailStatusMsg.className = "mcp-status-msg status-success";
        realMailStatusMsg.textContent = `✓ Mailbox verified and connected! (${email})`;
        realMailStatusMsg.classList.remove("hidden");
      }
      updateMailMcpUI(data.status);
      setTimeout(() => {
        if (mailMcpSetupPanel) mailMcpSetupPanel.classList.add("hidden");
      }, 1200);
    } else {
      const errMsg = (data && (data.detail || data.error)) || "Failed to verify credentials with mail server.";
      if (realMailStatusMsg) {
        realMailStatusMsg.className = "mcp-status-msg status-error";
        realMailStatusMsg.textContent = `Verification Failed: ${errMsg}`;
        realMailStatusMsg.classList.remove("hidden");
      }
    }
  } catch (err) {
    console.error("Connect real mail error:", err);
    if (realMailStatusMsg) {
      realMailStatusMsg.className = "mcp-status-msg status-error";
      realMailStatusMsg.textContent = `Connection error: ${err.message || "Backend unreachable"}`;
      realMailStatusMsg.classList.remove("hidden");
    }
  } finally {
    if (connectRealMailBtn) {
      connectRealMailBtn.disabled = false;
      connectRealMailBtn.textContent = "🔗 Connect & Verify Mailbox";
    }
  }
}

async function initMailMcp() {
  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/status`);
    if (res.ok) {
      const data = await res.json();
      updateMailMcpUI(data);
    }
  } catch (err) {
    console.debug("Mail MCP service check:", err);
  }
}

async function handleSetupGuerrilla(e) {
  if (e) e.preventDefault();
  if (setupGuerrillaBtn) {
    setupGuerrillaBtn.disabled = true;
    setupGuerrillaBtn.textContent = "Provisioning Guerrilla Mail...";
  }
  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/setup-guerrilla`, { method: "POST" });
    if (res.ok) {
      const state = await res.json();
      updateMailMcpUI(state);
      if (mailMcpSetupPanel) mailMcpSetupPanel.classList.add("hidden");
    }
  } catch (err) {
    console.error("Guerrilla Mail setup error:", err);
  } finally {
    if (setupGuerrillaBtn) {
      setupGuerrillaBtn.disabled = false;
      setupGuerrillaBtn.textContent = "⚡ Setup Guerrilla for Demo";
    }
  }
}

async function handleDisconnectMail(e) {
  if (e) e.preventDefault();
  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/disconnect`, { method: "POST" });
    if (res.ok) {
      const state = await res.json();
      updateMailMcpUI(state);
    }
  } catch (err) {
    console.error("Mail disconnect error:", err);
  }
}

async function handleSyncMail(e) {
  if (e) e.preventDefault();
  if (mailSyncBtn) {
    mailSyncBtn.textContent = "🔄 ...";
    mailSyncBtn.disabled = true;
  }
  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/inbox`);
    if (res.ok) {
      const data = await res.json();
      if (data && data.threads) {
        renderConversationThreads(data.threads);
        if (mailThreadCount) mailThreadCount.textContent = String(data.threads.length);
      }
    }
    initMailMcp();
  } catch (err) {
    console.error("Sync mail inbox error:", err);
  } finally {
    if (mailSyncBtn) {
      mailSyncBtn.textContent = "🔄 Sync";
      mailSyncBtn.disabled = false;
    }
  }
}

// Report Modal Handlers
async function handleOpenReportModal(e) {
  if (e) e.preventDefault();
  if (!lastDisplayedScan) return;

  // Auto-connect Guerrilla Mail if not yet connected for smooth demo
  if (!mailMcpConnected) {
    await handleSetupGuerrilla();
  }

  const domain = extractDomain(currentUrl || (lastDisplayedScan && lastDisplayedScan.policy_url) || "");
  const platformName = lastDisplayedScan.platform_name || extractPlatformName(currentUrl);
  const policyRisk = lastDisplayedScan.policy_risk || "";
  const riskLevel = lastDisplayedScan.risk_level || "HIGH";
  const breachFound = Boolean(lastDisplayedScan.breach_found);
  const breachNames = Array.isArray(lastDisplayedScan.breach_names) ? lastDisplayedScan.breach_names : [];
  const breachYear = lastDisplayedScan.breach_year || "";
  const breachTags = lastDisplayedScan.breach_tags || "";
  const breachRecords = Number(lastDisplayedScan.breach_records) || 0;

  let sourcedEmail = "";
  if (lastDisplayedScan.actions && Array.isArray(lastDisplayedScan.actions.sourced_contact_emails) && lastDisplayedScan.actions.sourced_contact_emails.length > 0) {
    sourcedEmail = lastDisplayedScan.actions.sourced_contact_emails[0];
  }

  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/generate-report`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domain,
        platform_name: platformName,
        policy_risk: policyRisk,
        risk_level: riskLevel,
        breach_found: breachFound,
        breach_names: breachNames,
        breach_year: breachYear,
        breach_tags: breachTags,
        breach_records: breachRecords,
        user_email: mailMcpEmail,
        sourced_email: sourcedEmail,
      })
    });

    if (res.ok) {
      const report = await res.json();
      if (reportRecipientInput) reportRecipientInput.value = report.recipient;
      if (reportSenderInput) reportSenderInput.value = report.sender || mailMcpEmail || "protex-agent@guerrillamailblock.com";
      if (reportSubjectInput) reportSubjectInput.value = report.subject;
      if (reportBodyTextarea) reportBodyTextarea.value = report.body;
      if (reportModalOverlay) reportModalOverlay.classList.remove("hidden");
      return;
    }
  } catch (err) {
    console.debug("Backend generate-report error:", err);
  }

  // Fallback local report generation
  const recipient = sourcedEmail || (domain ? `privacy@${domain}` : "privacy@target.com");
  const subject = `URGENT: Formal Notice of Data Violation & Erasure Demand — ${platformName || domain}`;
  const body = `To the Privacy Directorate of ${platformName || domain},\n\n` +
    `This is a formal statutory notice under GDPR Art. 17 / CCPA § 1798.105 demanding immediate deletion of all personal data, tracking identifiers, and accounts.\n\n` +
    `Identified Grounds:\n` +
    `- Policy Liability: ${policyRisk || "Predatory data sharing/liability terms identified."}\n` +
    `- Breach Records: Public breach exposure confirmed in XposedOrNot corpus.\n\n` +
    `This matter is tracked autonomously by the user's Protex AI Agent. All compliance responses should be directed to ${mailMcpEmail}.\n\n` +
    `Sincerely,\nProtex Autonomous Guardian`;

  if (reportRecipientInput) reportRecipientInput.value = recipient;
  if (reportSenderInput) reportSenderInput.value = mailMcpEmail || "protex-agent@guerrillamailblock.com";
  if (reportSubjectInput) reportSubjectInput.value = subject;
  if (reportBodyTextarea) reportBodyTextarea.value = body;
  if (reportModalOverlay) reportModalOverlay.classList.remove("hidden");
}

function handleCloseReportModal() {
  if (reportModalOverlay) reportModalOverlay.classList.add("hidden");
}

function handleCopyReport(e) {
  if (e) e.preventDefault();
  if (reportBodyTextarea && navigator.clipboard) {
    navigator.clipboard.writeText(reportBodyTextarea.value);
    if (copyReportBtn) {
      const prev = copyReportBtn.textContent;
      copyReportBtn.textContent = "✓ Copied!";
      setTimeout(() => { copyReportBtn.textContent = prev; }, 1500);
    }
  }
}

async function handleConfirmSendReport(e) {
  if (e) e.preventDefault();
  const domain = extractDomain(currentUrl || (lastDisplayedScan && lastDisplayedScan.policy_url) || "");
  const platformName = (lastDisplayedScan && lastDisplayedScan.platform_name) || extractPlatformName(currentUrl);
  const recipient = (reportRecipientInput && reportRecipientInput.value) || `privacy@${domain}`;
  const subject = (reportSubjectInput && reportSubjectInput.value) || "Formal Data Deletion Request";
  const body = (reportBodyTextarea && reportBodyTextarea.value) || "";

  if (confirmSendReportBtn) {
    confirmSendReportBtn.disabled = true;
    confirmSendReportBtn.textContent = "Dispatching via Agent...";
  }

  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domain,
        platform_name: platformName,
        recipient,
        subject,
        body,
      })
    });
    if (res.ok) {
      handleCloseReportModal();
      await handleOpenConversations();
    }
  } catch (err) {
    console.error("Failed to send report:", err);
  } finally {
    if (confirmSendReportBtn) {
      confirmSendReportBtn.disabled = false;
      confirmSendReportBtn.textContent = "🚀 Dispatch via Agent MCP";
    }
  }
}

// Conversation Drawer Handlers
async function handleOpenConversations(e) {
  if (e) e.preventDefault();
  if (conversationModalOverlay) conversationModalOverlay.classList.remove("hidden");
  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/threads`);
    if (res.ok) {
      const data = await res.json();
      renderConversationThreads(data.threads || []);
      if (mailThreadCount) mailThreadCount.textContent = String((data.threads || []).length);
    }
  } catch (err) {
    console.error("Load threads error:", err);
  }
}

function handleCloseConversations() {
  if (conversationModalOverlay) conversationModalOverlay.classList.add("hidden");
}

async function handleSimulateReply(e) {
  if (e) e.preventDefault();
  const domain = extractDomain(currentUrl || (lastDisplayedScan && lastDisplayedScan.policy_url) || "");
  if (simulateReplyBtn) {
    simulateReplyBtn.disabled = true;
    simulateReplyBtn.textContent = "Simulating DPO Reply...";
  }
  try {
    const res = await fetch(`${API_BASE_URL}/v2/mcp/mail/simulate-reply`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain })
    });
    if (res.ok) {
      const tRes = await fetch(`${API_BASE_URL}/v2/mcp/mail/threads`);
      if (tRes.ok) {
        const tData = await tRes.json();
        renderConversationThreads(tData.threads || []);
      }
    }
  } catch (err) {
    console.error("Simulate reply error:", err);
  } finally {
    if (simulateReplyBtn) {
      simulateReplyBtn.disabled = false;
      simulateReplyBtn.textContent = "🧪 Simulate Company Reply (Demo)";
    }
  }
}

function renderConversationThreads(threads) {
  if (!conversationThreadList) return;
  conversationThreadList.replaceChildren();

  if (!threads || !threads.length) {
    const empty = document.createElement("div");
    empty.className = "thread-empty-state";
    empty.textContent = "No active correspondence threads yet. Dispatched reports will appear here.";
    conversationThreadList.appendChild(empty);
    return;
  }

  for (const thread of threads) {
    const card = document.createElement("div");
    card.className = "thread-card";

    const header = document.createElement("div");
    header.className = "thread-header";

    const title = document.createElement("div");
    title.className = "thread-title";
    title.textContent = `${thread.platform_name || thread.domain} (${thread.domain})`;

    const badge = document.createElement("div");
    badge.className = "thread-badge";
    badge.textContent = thread.status ? thread.status.toUpperCase() : "ACTIVE";

    header.appendChild(title);
    header.appendChild(badge);
    card.appendChild(header);

    const msgsContainer = document.createElement("div");
    msgsContainer.className = "thread-messages";

    const messages = thread.messages || [];
    for (const msg of messages) {
      const msgItem = document.createElement("div");
      msgItem.className = `msg-item ${msg.direction === "outbound" ? "msg-outbound" : "msg-inbound"}`;

      const headerRow = document.createElement("div");
      headerRow.className = "msg-header-row";

      const fromSpan = document.createElement("span");
      fromSpan.className = "msg-from";
      fromSpan.textContent = msg.direction === "outbound"
        ? `Outbound (Agent → ${msg.recipient})`
        : `Inbound (${msg.sender})`;

      const timeSpan = document.createElement("span");
      timeSpan.textContent = msg.timestamp ? new Date(msg.timestamp).toLocaleTimeString() : "";

      headerRow.appendChild(fromSpan);
      headerRow.appendChild(timeSpan);
      msgItem.appendChild(headerRow);

      const subj = document.createElement("div");
      subj.className = "msg-subject";
      subj.textContent = msg.subject || "(No Subject)";
      msgItem.appendChild(subj);

      const bodyText = document.createElement("div");
      bodyText.className = "msg-body-text";
      bodyText.textContent = msg.body || "";
      msgItem.appendChild(bodyText);

      if (msg.agent_analysis) {
        const analysisPill = document.createElement("div");
        analysisPill.className = "agent-analysis-callout";
        analysisPill.innerHTML = `<span>🤖</span> <span>${escapeHtml(msg.agent_analysis)}</span>`;
        msgItem.appendChild(analysisPill);
      }

      msgsContainer.appendChild(msgItem);
    }

    card.appendChild(msgsContainer);
    conversationThreadList.appendChild(card);
  }
}

function escapeHtml(str) {
  if (!str) return "";
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// ==========================================================================
// DASHBOARD & AUDIT TRAIL CONTROLLER
// ==========================================================================

// Tab Switching Controller (Scanner vs Dashboard) with Adaptive Real-Time Polling
let dashboardPollTimer = null;

function startDashboardPolling() {
  stopDashboardPolling();
  loadDashboardTraces();
  dashboardPollTimer = setInterval(() => {
    if (dashboardView && !dashboardView.classList.contains("hidden")) {
      loadDashboardTraces();
    }
  }, 4000);
}

function stopDashboardPolling() {
  if (dashboardPollTimer) {
    clearInterval(dashboardPollTimer);
    dashboardPollTimer = null;
  }
}

function switchTab(tab) {
  if (tab === "dashboard") {
    if (tabDashboardBtn) tabDashboardBtn.classList.add("active");
    if (tabScannerBtn) tabScannerBtn.classList.remove("active");
    if (dashboardView) dashboardView.classList.remove("hidden");
    if (scannerView) scannerView.classList.add("hidden");
    startDashboardPolling();
  } else {
    if (tabScannerBtn) tabScannerBtn.classList.add("active");
    if (tabDashboardBtn) tabDashboardBtn.classList.remove("active");
    if (scannerView) scannerView.classList.remove("hidden");
    if (dashboardView) dashboardView.classList.add("hidden");
    stopDashboardPolling();
  }
}

// Per-date group expand/collapse state tracking: Map<dateKey, boolean>
const dateGroupExpandedState = new Map();

function getRecordDateInfo(timestamp) {
  if (!timestamp) return { dateKey: "unknown", dateObj: null };
  const d = new Date(timestamp);
  if (isNaN(d.getTime())) return { dateKey: "unknown", dateObj: null };

  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return {
    dateKey: `${y}-${m}-${day}`,
    dateObj: d
  };
}

function isCurrentDate(dateObj) {
  if (!dateObj) return false;
  const now = new Date();
  return (
    dateObj.getFullYear() === now.getFullYear() &&
    dateObj.getMonth() === now.getMonth() &&
    dateObj.getDate() === now.getDate()
  );
}

function isYesterdayDate(dateObj) {
  if (!dateObj) return false;
  const now = new Date();
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1);
  return (
    dateObj.getFullYear() === yesterday.getFullYear() &&
    dateObj.getMonth() === yesterday.getMonth() &&
    dateObj.getDate() === yesterday.getDate()
  );
}

function formatDateGroupTitle(dateObj) {
  if (!dateObj) return "Undated Activity";

  const formattedDate = dateObj.toLocaleDateString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric"
  });

  if (isCurrentDate(dateObj)) {
    return `Today · ${formattedDate}`;
  } else if (isYesterdayDate(dateObj)) {
    return `Yesterday · ${formattedDate}`;
  } else {
    return formattedDate;
  }
}

function createAuditItemElement(rec) {
  const item = document.createElement("div");
  const itemKey = `${rec.timestamp || ""}_${rec.url || ""}_${rec.action || ""}_${rec.trigger || ""}`;
  const isExpanded = Boolean(auditItemExpandedState.get(itemKey));

  item.className = `audit-item${isExpanded ? " expanded" : ""}`;

  const action = text(rec.action, "scan");
  let badgeClass = "audit-badge-scan";
  let actionLabel = action.toUpperCase();

  if (action.includes("kill") || rec.canary_detected) {
    badgeClass = "audit-badge-kill";
    actionLabel = rec.canary_detected ? "CANARY TRIP" : (action === "emergency_kill" ? "KILL SWITCH" : action.toUpperCase());
  } else if (action === "reset") {
    badgeClass = "audit-badge-reset";
    actionLabel = "SYSTEM RESET";
  } else if (action === "blocked_local") {
    badgeClass = "audit-badge-kill";
    actionLabel = "BLOCKED LOCAL";
  } else if (action === "exposure_audit") {
    badgeClass = "audit-badge-agent";
    actionLabel = "EXPOSURE AUDIT";
  } else if (action === "monitor_scan") {
    badgeClass = "audit-badge-agent";
    actionLabel = "MONITOR SCAN";
  } else if (action === "capture") {
    badgeClass = "audit-badge-scan";
    actionLabel = "DOM CAPTURE";
  }

  let timeStr = "";
  if (rec.timestamp) {
    try {
      const d = new Date(rec.timestamp);
      timeStr = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      timeStr = rec.timestamp;
    }
  }

  let targetDisplay = rec.url || "Local System Operation";
  try {
    if (rec.url && rec.url.startsWith("http")) {
      const u = new URL(rec.url);
      targetDisplay = u.hostname + (u.pathname.length > 1 ? u.pathname : "");
    }
  } catch {
    targetDisplay = rec.url;
  }

  const pills = document.createElement("div");
  pills.className = "audit-meta-row";
  if (rec.policy_url) {
    let policyPath = rec.policy_url;
    try { policyPath = new URL(rec.policy_url).pathname; } catch {}
    pills.appendChild(textNode("span", `Policy: ${policyPath} (${rec.fetch_method || "HTTP"})`, "audit-pill"));
  }
  if (rec.breach_status === "success" && rec.breach_found === true) {
    pills.appendChild(textNode("span", `Corpus matches (${rec.breach_count || 1})`, "audit-pill audit-pill-danger"));
  } else if (rec.breach_status === "success" && rec.breach_found === false) {
    pills.appendChild(textNode("span", "No public-corpus match", "audit-pill audit-pill-ok"));
  } else if (typeof rec.breach_found === "boolean" || rec.breach_status) {
    pills.appendChild(textNode("span", "Breach lookup unavailable", "audit-pill"));
  }
  if (rec.canary_detected) {
    pills.appendChild(textNode("span", "Trap Canary Blocked", "audit-pill audit-pill-danger"));
  }
  if (rec.action === "exposure_audit") {
    const riskLvl = rec.overall_risk || rec.risk_level;
    if (riskLvl) {
      const isHighRisk = ["HIGH", "CRITICAL"].includes(String(riskLvl).toUpperCase());
      pills.appendChild(textNode("span", `Risk: ${riskLvl}`, isHighRisk ? "audit-pill audit-pill-danger" : "audit-pill audit-pill-ok"));
    }
    if (rec.total_breaches > 0) {
      pills.appendChild(textNode("span", `${rec.total_breaches} breaches found`, "audit-pill audit-pill-danger"));
    }
    if (rec.total_pastes > 0) {
      pills.appendChild(textNode("span", `${rec.total_pastes} paste dumps`, "audit-pill"));
    }
    if (rec.total_footprints > 0) {
      pills.appendChild(textNode("span", `${rec.total_footprints} OSINT profiles`, "audit-pill"));
    }
    if (rec.safe === true) {
      pills.appendChild(textNode("span", "Safe (0 exposures)", "audit-pill audit-pill-ok"));
    }
  }
  if (rec.action === "monitor_scan") {
    if (rec.state) {
      const isFailed = rec.state === "failed" || rec.state === "interrupted";
      pills.appendChild(textNode("span", `State: ${rec.state}`, isFailed ? "audit-pill audit-pill-danger" : "audit-pill audit-pill-ok"));
    }
    if (rec.error_code) {
      pills.appendChild(textNode("span", `Error: ${rec.error_code}`, "audit-pill audit-pill-warning"));
    }
  }

  const top = document.createElement("div");
  top.className = "audit-item-top";

  const badgeWrap = document.createElement("div");
  badgeWrap.style.display = "flex";
  badgeWrap.style.alignItems = "center";
  badgeWrap.style.gap = "6px";
  badgeWrap.appendChild(textNode("span", actionLabel, `audit-badge ${badgeClass}`));
  if (rec.trigger === "agent_mode") {
    badgeWrap.appendChild(textNode("span", "AGENT AUTO", "audit-badge audit-badge-agent"));
  } else if (rec.trigger === "visit") {
    badgeWrap.appendChild(textNode("span", "PASSIVE VISIT", "audit-badge audit-badge-agent"));
  } else if (rec.trigger === "scheduled") {
    badgeWrap.appendChild(textNode("span", "SCHEDULED", "audit-badge audit-badge-agent"));
  } else if (rec.trigger === "rendered_capture") {
    badgeWrap.appendChild(textNode("span", "DOM SNAPSHOT", "audit-badge audit-badge-scan"));
  }
  top.appendChild(badgeWrap);

  const rightWrap = document.createElement("div");
  rightWrap.style.display = "flex";
  rightWrap.style.alignItems = "center";
  rightWrap.style.gap = "6px";
  rightWrap.appendChild(textNode("span", timeStr, "audit-time"));

  const chevron = document.createElement("span");
  chevron.className = "audit-item-chevron";
  chevron.innerHTML = `<svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>`;
  rightWrap.appendChild(chevron);
  top.appendChild(rightWrap);

  const target = textNode("div", targetDisplay, "audit-url");
  target.title = text(rec.url, "");
  item.append(top, target);
  if (pills.childNodes.length) item.appendChild(pills);

  // Expandable Detail Container
  const details = document.createElement("div");
  details.className = "audit-item-details";

  const grid = document.createElement("div");
  grid.className = "audit-details-grid";

  function addCell(key, val) {
    const cell = document.createElement("div");
    cell.className = "audit-detail-cell";
    cell.appendChild(textNode("span", key, "audit-detail-key"));
    cell.appendChild(textNode("span", val, "audit-detail-val"));
    grid.appendChild(cell);
  }

  addCell("Trigger Mode", rec.trigger === "agent_mode" ? "Autonomous Agent" : (rec.trigger === "rendered_capture" ? "Rendered DOM Capture" : (rec.trigger === "visit" ? "Passive Monitor Visit" : (rec.trigger === "scheduled" ? "Scheduled Watch List" : "Manual User Request"))));
  addCell("Action", actionLabel);
  addCell("Requested URL", rec.url || "N/A");
  if (rec.action === "exposure_audit") {
    addCell("Exposure Risk", rec.overall_risk || rec.risk_level || (rec.safe ? "SAFE" : "UNKNOWN"));
    addCell("Total Breaches", String(rec.total_breaches ?? 0));
    addCell("Total Pastes", String(rec.total_pastes ?? 0));
    addCell("Public Profiles", String(rec.total_footprints ?? 0));
  } else if (rec.action === "monitor_scan") {
    addCell("Monitor State", (rec.state || "N/A").toUpperCase());
    if (rec.job_id) addCell("Job ID", rec.job_id);
    if (rec.error_code) addCell("Diagnostic Code", rec.error_code);
    addCell("Attempts", String(rec.attempts ?? 1));
  } else {
    addCell("Policy Document", rec.policy_url || "None resolved");
    addCell("Fetch Method", rec.fetch_method ? rec.fetch_method.toUpperCase() : "N/A");
    addCell("Breach Exposure", rec.breach_found ? `Found (${rec.breach_count || 1} match)` : (rec.breach_status === "success" ? "No match" : "Unavailable"));
    addCell("Canary Status", rec.canary_detected ? "TRIP DETECTED" : "Clean");
  }
  addCell("Timestamp", rec.timestamp || "N/A");

  details.appendChild(grid);

  // Policy Findings Quotes & Explanations
  if (Array.isArray(rec.findings) && rec.findings.length > 0) {
    const findingsContainer = document.createElement("div");
    findingsContainer.style.display = "flex";
    findingsContainer.style.flexDirection = "column";
    findingsContainer.style.gap = "6px";
    findingsContainer.style.marginTop = "4px";

    rec.findings.forEach((finding) => {
      const block = document.createElement("div");
      block.className = "audit-finding-block";

      const fHead = document.createElement("div");
      fHead.className = "audit-finding-head";
      fHead.appendChild(textNode("span", (finding.category || "PRIVACY CLAUSE").toUpperCase(), "audit-finding-category"));
      if (finding.level) {
        const isCritical = finding.level.toLowerCase() === "high" || finding.level.toLowerCase() === "critical";
        const levelBadge = textNode("span", finding.level.toUpperCase(), isCritical ? "card-badge badge-critical" : "card-badge badge-warning");
        levelBadge.style.fontSize = "8px";
        levelBadge.style.padding = "0 4px";
        fHead.appendChild(levelBadge);
      }
      block.appendChild(fHead);

      const quoteStr = finding.exact_quote || finding.quote;
      if (quoteStr) {
        block.appendChild(textNode("div", `"${quoteStr}"`, "audit-finding-quote"));
      }
      const descStr = finding.risk_summary || finding.explanation || (finding.level ? `Identified as ${finding.level} potential liability.` : "");
      if (descStr) {
        const expl = textNode("div", descStr);
        expl.style.fontSize = "11px";
        expl.style.color = "var(--text-body)";
        expl.style.lineHeight = "1.35";
        block.appendChild(expl);
      }
      findingsContainer.appendChild(block);
    });

    details.appendChild(findingsContainer);
  } else if (rec.summary) {
    const summaryP = textNode("p", rec.summary);
    summaryP.style.fontSize = "11px";
    summaryP.style.color = "var(--text-body)";
    summaryP.style.margin = "2px 0 0 0";
    details.appendChild(summaryP);
  }

  item.appendChild(details);

  // Click handler to toggle expansion
  item.addEventListener("click", () => {
    const selection = window.getSelection ? window.getSelection().toString() : "";
    if (selection) return;

    const nextState = !item.classList.contains("expanded");
    if (nextState) {
      item.classList.add("expanded");
    } else {
      item.classList.remove("expanded");
    }
    auditItemExpandedState.set(itemKey, nextState);
  });

  return item;
}

// Load and Render Dashboard Traces & Metrics from Backend
async function loadDashboardTraces() {
  const sequence = ++dashboardSequence;
  const control = observedControlGeneration;
  try {
    const response = await fetch(`${API_BASE_URL}/traces?limit=50`);
    if (!response.ok) {
      if (healthDot) {
        healthDot.style.color = "var(--red)";
        healthDot.style.backgroundColor = "var(--red)";
      }
      if (healthStatusTitle) healthStatusTitle.textContent = "Telemetry Service Degraded";
      if (healthDesc) healthDesc.textContent = `Backend returned HTTP ${response.status}. Re-arming or restarting local service may be required.`;
      return;
    }

    const data = await response.json();
    if (sequence !== dashboardSequence || control !== observedControlGeneration) return;
    if (Number.isInteger(data.kill_switch_generation)) observedBackendGeneration = data.kill_switch_generation;
    const metrics = data.metrics || {};
    const traces = Array.isArray(data.traces) ? data.traces : [];
    const totalCount = typeof data.total === "number" ? data.total : traces.length;

    // Update Tab Badge and Counters
    if (tabTraceCount) tabTraceCount.textContent = totalCount;
    if (auditCountBadge) auditCountBadge.textContent = `${totalCount} records`;

    // Update Metrics
    if (statTotalScans) statTotalScans.textContent = metrics.total_scans ?? totalCount;
    if (statLiabilities) statLiabilities.textContent = metrics.liabilities_flagged ?? 0;
    if (statBreaches) statBreaches.textContent = metrics.breaches_found ?? 0;
    if (statCanaries) statCanaries.textContent = metrics.canaries_neutralized ?? 0;

    // Update System Health Indicator
    if (data.kill_switch_active) {
      if (!isTerminated && !resetInProgress) {
        triggerLocalKillSwitch("Backend dashboard reports an active kill switch.", true, true, control);
      }
      if (healthDot) {
        healthDot.style.color = "var(--red)";
        healthDot.style.backgroundColor = "var(--red)";
      }
      if (healthStatusTitle) healthStatusTitle.textContent = "KILL SWITCH ENGAGED";
      if (healthDesc) healthDesc.textContent = "Pipeline execution halted by kill switch. Re-arm system to resume scanning.";
      if (resetSystemBtn) resetSystemBtn.classList.remove("hidden");
    } else if (!isTerminated) {
      if (healthDot) {
        healthDot.style.color = "var(--green)";
        healthDot.style.backgroundColor = "var(--green)";
      }
      if (healthStatusTitle) healthStatusTitle.textContent = "System Armed & Operational";
      if (healthDesc) healthDesc.textContent = "HTML sanitization and threat defense active. Policy telemetry adaptively synchronized with local traces.";
      if (resetSystemBtn) resetSystemBtn.classList.add("hidden");
    } else {
      if (healthDot) {
        healthDot.style.color = "var(--red)";
        healthDot.style.backgroundColor = "var(--red)";
      }
      if (healthStatusTitle) healthStatusTitle.textContent = "LOCALLY STOPPED — BACKEND UNCONFIRMED";
      if (healthDesc) healthDesc.textContent = "Extension scanning remains locked. This response does not confirm a backend shutdown; explicitly re-arm to resume.";
      triggerLocalKillSwitch("Local scanning remains stopped; the latest backend status does not confirm a shutdown.", false);
      chrome.runtime.sendMessage({ type: "RECONCILE_BACKEND_CLEAR",
        expectedInvalidationGeneration: control }).catch(() => {});
    }

    // Render Audit List with Date-based Groupings
    if (!auditList) return;

    if (traces.length === 0) {
      auditList.replaceChildren(textNode("div", "No audit records found yet. Run a scan to generate traces.", "audit-empty-state"));
      return;
    }

    // Group traces by date
    const groupsMap = new Map();
    traces.forEach((rec) => {
      const { dateKey, dateObj } = getRecordDateInfo(rec.timestamp);
      if (!groupsMap.has(dateKey)) {
        groupsMap.set(dateKey, {
          dateKey,
          dateObj,
          records: []
        });
      }
      groupsMap.get(dateKey).records.push(rec);
    });

    // Sort date groups descending (newest dates first; unknown at bottom)
    const sortedGroups = Array.from(groupsMap.values()).sort((a, b) => {
      if (!a.dateObj && !b.dateObj) return 0;
      if (!a.dateObj) return 1;
      if (!b.dateObj) return -1;
      return b.dateObj.getTime() - a.dateObj.getTime();
    });

    auditList.replaceChildren();

    sortedGroups.forEach((group) => {
      const isCurrent = isCurrentDate(group.dateObj);
      // Default: Current date is expanded, others are collapsed
      const isExpanded = dateGroupExpandedState.has(group.dateKey)
        ? Boolean(dateGroupExpandedState.get(group.dateKey))
        : isCurrent;

      const groupContainer = document.createElement("div");
      groupContainer.className = `audit-date-group ${isExpanded ? "expanded" : "collapsed"}`;
      groupContainer.setAttribute("data-date", group.dateKey);

      const headerBtn = document.createElement("button");
      headerBtn.type = "button";
      headerBtn.className = `audit-date-header${isCurrent ? " is-today" : ""}`;
      headerBtn.setAttribute("aria-expanded", isExpanded ? "true" : "false");
      headerBtn.setAttribute("aria-label", `Toggle records for ${formatDateGroupTitle(group.dateObj)}`);

      const leftContainer = document.createElement("div");
      leftContainer.className = "audit-date-header-left";

      const chevronSpan = document.createElement("span");
      chevronSpan.className = "audit-date-chevron";
      chevronSpan.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>`;

      const titleSpan = textNode("span", formatDateGroupTitle(group.dateObj), "audit-date-title");
      leftContainer.append(chevronSpan, titleSpan);

      if (isCurrent) {
        const todayBadge = textNode("span", "TODAY", "audit-today-badge");
        leftContainer.appendChild(todayBadge);
      }

      const recCount = group.records.length;
      const countBadge = textNode("span", `${recCount} ${recCount === 1 ? "record" : "records"}`, "audit-date-count");

      headerBtn.append(leftContainer, countBadge);

      const recordsContainer = document.createElement("div");
      recordsContainer.className = "audit-date-records";

      group.records.forEach((rec) => {
        recordsContainer.appendChild(createAuditItemElement(rec));
      });

      headerBtn.addEventListener("click", () => {
        const isCurrentlyExpanded = groupContainer.classList.contains("expanded");
        const nextExpanded = !isCurrentlyExpanded;

        if (nextExpanded) {
          groupContainer.classList.remove("collapsed");
          groupContainer.classList.add("expanded");
          headerBtn.setAttribute("aria-expanded", "true");
        } else {
          groupContainer.classList.remove("expanded");
          groupContainer.classList.add("collapsed");
          headerBtn.setAttribute("aria-expanded", "false");
        }
        dateGroupExpandedState.set(group.dateKey, nextExpanded);
      });

      groupContainer.append(headerBtn, recordsContainer);
      auditList.appendChild(groupContainer);
    });

  } catch (err) {
    console.debug("Dashboard audit poll failed:", err);
    if (healthDot) {
      healthDot.style.color = "var(--text-muted)";
      healthDot.style.backgroundColor = "var(--text-muted)";
    }
    if (healthStatusTitle) healthStatusTitle.textContent = "Backend Offline";
    if (healthDesc) healthDesc.textContent = "Could not reach Protex backend at http://localhost:8000. Start backend to view live telemetry.";
  }
}

// Re-arm system via /reset endpoint
async function handleSystemReset() {
  if (resetInProgress) return;
  // Bind authorization to the backend generation already visible when the
  // user clicked, not a newer kill discovered by a delayed status request.
  const expectedGeneration = observedBackendGeneration;
  const attempt = { operationId: crypto.randomUUID() };
  pendingReset = attempt;
  ++controlActionSequence;
  resetInProgress = true;
  const killSequence = localKillSequence;
  unacknowledgedKill = null;
  triggerLocalKillSwitch("System reset in progress.", false);
  if (resetSystemBtn) resetSystemBtn.disabled = true;
  try {
    const invalidation = await chrome.runtime.sendMessage({
      type: "INVALIDATE_SCANS", locked: true, reason: "System reset in progress.", action: "reset_start",
      operationId: attempt.operationId
    });
    if (pendingReset !== attempt) return;
    if (!invalidation || !invalidation.accepted) throw new Error("Unable to invalidate prior scans.");
    if (!acceptControlGeneration(invalidation.invalidationGeneration)) {
      throw new Error("A newer system state superseded this reset.");
    }
    if (!Number.isInteger(expectedGeneration)) {
      const stateResponse = await fetch(`${API_BASE_URL}/health`);
      const backendState = await stateResponse.json();
      if (pendingReset !== attempt) return;
      if (!stateResponse.ok || !Number.isInteger(backendState.kill_switch_generation)) {
        throw new Error("Unable to establish the backend kill generation.");
      }
      observedBackendGeneration = backendState.kill_switch_generation;
      throw new Error("Backend state refreshed. Review the current state, then click Re-arm again.");
    }
    if (killSequence !== localKillSequence || observedControlGeneration !== invalidation.invalidationGeneration) {
      throw new Error("A newer control action superseded this reset.");
    }
    const res = await fetch(`${API_BASE_URL}/reset`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ expected_generation: expectedGeneration })
    });
    if (pendingReset !== attempt) return;
    if (res.ok) {
      if (killSequence !== localKillSequence) throw new Error("A new kill superseded this reset.");
      const unlocked = await chrome.runtime.sendMessage({
        type: "INVALIDATE_SCANS", locked: false, reason: "System reset completed.",
        expectedInvalidationGeneration: invalidation.invalidationGeneration,
        operationId: attempt.operationId
      });
      if (pendingReset !== attempt) return;
      if (!unlocked || !unlocked.accepted) throw new Error("A newer kill or reset superseded this reset.");
      if (killSequence !== localKillSequence || !acceptControlGeneration(unlocked.invalidationGeneration)) {
        throw new Error("A newer kill superseded this reset response.");
      }
      isTerminated = false;
      resetInProgress = false;
      document.body.classList.remove("state-terminated");
      setStatus("idle");
      if (scanBtn) {
        scanBtn.disabled = true;
        const scanTextNode = scanBtn.querySelector(".btn-text");
        if (scanTextNode) scanTextNode.textContent = "Scan Current Tab";
      }
      if (killBtn) {
        killBtn.disabled = false;
        killBtn.textContent = "TRIGGER SYSTEM SHUTDOWN";
      }
      if (targetUrlEl && currentUrl) {
        targetUrlEl.textContent = currentUrl;
      }
      if (resetSystemBtn) {
        resetSystemBtn.classList.add("hidden");
      }
      resetUI();
      await refreshTabInfo();
      if (pendingReset !== attempt) return;
      loadDashboardTraces();
    } else {
      throw new Error(`Backend reset rejected (HTTP ${res.status}).`);
    }
  } catch (err) {
    if (pendingReset !== attempt) return;
    console.error("Failed to re-arm system:", err);
    triggerLocalKillSwitch(`Reset was not confirmed; scanning remains locked. ${err.message || ""}`, false);
    loadDashboardTraces();
  } finally {
    if (pendingReset === attempt) {
      pendingReset = null;
      resetInProgress = false;
      if (resetSystemBtn) resetSystemBtn.disabled = false;
    }
  }
}

async function handleInitiateCapture() {
  if (isTerminated || resetInProgress || pendingScan) return;
  if (!currentTabId || !currentUrl) {
    showScanError("No active webpage available to capture.");
    return;
  }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId: currentTabId },
      func: () => {
        const clone = document.body.cloneNode(true);
        const drops = clone.querySelectorAll("script, style, noscript, iframe, form, input, select, textarea, button, [aria-hidden='true']");
        drops.forEach((el) => el.remove());
        return clone.innerText || clone.textContent || "";
      }
    });
    if (!results || !results[0] || !results[0].result) {
      showScanError("Could not extract rendered content from this tab.");
      return;
    }
    const rawText = results[0].result.trim();
    if (!rawText) {
      showScanError("Extracted tab content was empty.");
      return;
    }
    const truncatedText = rawText.slice(0, 2_000_000);
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(truncatedText));
    const digest = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");

    activeCaptureData = {
      url: currentUrl,
      tabId: currentTabId,
      text: truncatedText,
      digest: digest,
      generation: currentGeneration
    };

    if (captureSummary) {
      captureSummary.textContent = `URL: ${currentUrl}\nLength: ${truncatedText.length} chars\nSHA-256: ${digest.slice(0, 16)}...`;
    }
    if (capturePreviewCard) capturePreviewCard.classList.remove("hidden");
  } catch (err) {
    console.error("Capture failed:", err);
    showScanError(`Capture unavailable: ${err.message || err}`);
  }
}

async function handleConfirmCapture() {
  if (!activeCaptureData || isTerminated || resetInProgress) return;
  const capture = activeCaptureData;
  activeCaptureData = null;
  if (capturePreviewCard) capturePreviewCard.classList.add("hidden");

  if (capture.url !== currentUrl || capture.tabId !== currentTabId) {
    showScanError("Tab navigated since capture was initiated. Please re-capture.");
    return;
  }

  const snapshot = Object.freeze({
    requestId: crypto.randomUUID(),
    tabId: currentTabId,
    requestedUrl: currentUrl,
    navigationGeneration: currentGeneration || `gen:${currentTabId}:${currentUrl}`
  });

  abortPendingScan();
  const attempt = { snapshot, controller: new AbortController(), registered: false, errorShown: false };
  pendingScan = attempt;
  setStatus("scanning");
  if (scanBtn) scanBtn.disabled = true;
  if (captureBtn) captureBtn.disabled = true;
  if (resultsSection) resultsSection.classList.add("hidden");
  disableDrafts();

  try {
    const reg = await chrome.runtime.sendMessage({
      type: "BEGIN_SCAN", snapshot, windowId: panelWindowId
    });
    if (!ownsAttempt(attempt)) return;
    if (!reg || !reg.accepted) {
      throw new Error("Scan ownership could not be established. Refresh the tab and retry.");
    }
    attempt.registered = true;

    const response = await fetch(`${API_BASE_URL}/v2/capture`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Protex-Installation-Token": "protex-local-dev-key"
      },
      body: JSON.stringify({
        request_id: snapshot.requestId,
        url: snapshot.requestedUrl,
        captured_html: capture.text,
        sha256_digest: capture.digest
      }),
      signal: attempt.controller.signal
    });

    const data = await response.json();
    if (!ownsAttempt(attempt)) return;

    if (!response.ok) {
      const msg = data && data.detail && data.detail.message;
      throw new Error(msg || `Capture analysis failed (HTTP ${response.status}).`);
    }

    const saved = await acceptedIdentity("SAVE_SCAN_RESULT", snapshot, data);
    if (!ownsAttempt(attempt)) return;
    if (!saved) {
      showScanError("This result could not be bound to the tab.");
      return;
    }
    displayResults(data, snapshot);
    const scannedDomain = extractDomain(snapshot.requestedUrl);
    if (scannedDomain) {
      recordDomainScannedToday(scannedDomain);
    }
    loadDashboardTraces();
  } catch (err) {
    if (!ownsAttempt(attempt) || err.name === "AbortError") return;
    showScanError(err.message || "Capture scan failed.");
  } finally {
    if (ownsAttempt(attempt)) {
      pendingScan = null;
      if (scanBtn) scanBtn.disabled = false;
      if (captureBtn) captureBtn.disabled = false;
      setStatus("idle");
    }
  }
}

// Event Listeners
scanBtn.addEventListener("click", () => handleScan());
if (captureBtn) captureBtn.addEventListener("click", handleInitiateCapture);
if (closeCaptureBtn) closeCaptureBtn.addEventListener("click", () => {
  activeCaptureData = null;
  if (capturePreviewCard) capturePreviewCard.classList.add("hidden");
});
if (confirmCaptureBtn) confirmCaptureBtn.addEventListener("click", handleConfirmCapture);
killBtn.addEventListener("click", handleKillSwitch);
draftLegalBtn.addEventListener("click", handleDraftLegal);
if (tabScannerBtn) tabScannerBtn.addEventListener("click", () => switchTab("scanner"));
if (tabDashboardBtn) tabDashboardBtn.addEventListener("click", () => switchTab("dashboard"));
if (refreshTracesBtn) refreshTracesBtn.addEventListener("click", loadDashboardTraces);
if (resetSystemBtn) resetSystemBtn.addEventListener("click", handleSystemReset);

// Mail MCP & Report Event Listeners
if (openMailSetupBtn) openMailSetupBtn.addEventListener("click", () => {
  if (mailMcpSetupPanel) mailMcpSetupPanel.classList.toggle("hidden");
});
if (closeMailSetupBtn) closeMailSetupBtn.addEventListener("click", () => {
  if (mailMcpSetupPanel) mailMcpSetupPanel.classList.add("hidden");
});
if (setupGuerrillaBtn) setupGuerrillaBtn.addEventListener("click", handleSetupGuerrilla);
if (mcpTabGuerrillaBtn) mcpTabGuerrillaBtn.addEventListener("click", () => switchMcpTab("guerrilla"));
if (mcpTabRealBtn) mcpTabRealBtn.addEventListener("click", () => switchMcpTab("real"));
if (realMailPreset) realMailPreset.addEventListener("change", handlePresetChange);
if (toggleRealAdvancedBtn) toggleRealAdvancedBtn.addEventListener("click", () => {
  if (realMailAdvancedDrawer) realMailAdvancedDrawer.classList.toggle("hidden");
});
if (connectRealMailBtn) connectRealMailBtn.addEventListener("click", handleConnectRealMail);
if (mailDisconnectBtn) mailDisconnectBtn.addEventListener("click", handleDisconnectMail);
if (mailSyncBtn) mailSyncBtn.addEventListener("click", handleSyncMail);
if (mailInboxBtn) mailInboxBtn.addEventListener("click", handleOpenConversations);

if (reportViolationBtn) reportViolationBtn.addEventListener("click", handleOpenReportModal);
if (closeReportModalBtn) closeReportModalBtn.addEventListener("click", handleCloseReportModal);
if (cancelReportBtn) cancelReportBtn.addEventListener("click", handleCloseReportModal);
if (copyReportBtn) copyReportBtn.addEventListener("click", handleCopyReport);
if (openMailClientBtn) {
  openMailClientBtn.addEventListener("click", () => {
    const to = (reportRecipientInput && reportRecipientInput.value) || "privacy@target.com";
    const subject = (reportSubjectInput && reportSubjectInput.value) || "Formal Data Deletion Request";
    const body = (reportBodyTextarea && reportBodyTextarea.value) || "";
    const mailtoUrl = `mailto:${encodeURIComponent(to)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
    const mailLink = document.createElement("a");
    mailLink.href = mailtoUrl;
    mailLink.target = "_blank";
    mailLink.rel = "noopener noreferrer";
    document.body.appendChild(mailLink);
    mailLink.click();
    mailLink.remove();
  });
}
if (confirmSendReportBtn) confirmSendReportBtn.addEventListener("click", handleConfirmSendReport);

if (closeConversationModalBtn) closeConversationModalBtn.addEventListener("click", handleCloseConversations);
if (syncThreadInboxBtn) syncThreadInboxBtn.addEventListener("click", handleSyncMail);
if (simulateReplyBtn) simulateReplyBtn.addEventListener("click", handleSimulateReply);

// Listen for broadcast lifecycle messages from background.js
chrome.runtime.onMessage.addListener((message) => {
  if (!message) return;
  if (message.type === "EXPOSURE_RESULTS_UPDATED") {
    if (message.data) {
      renderExposureResults(message.data);
    }
    updateHourlyStatusUI();
    loadDashboardTraces();
    return;
  }
  if (message.type === "EXPOSURE_SCAN_STARTED") {
    if (exposureHourlyDesc) {
      exposureHourlyDesc.textContent = "Radar scanning in progress...";
    }
    return;
  }
  if (message.type === "SCAN_RESULT_SAVED") {
    loadDashboardTraces();
    return;
  }
  if (message.type === "BACKEND_CONFIRMATION_CLEARED") {
    if (message.invalidationGeneration === observedControlGeneration && isTerminated) {
      triggerLocalKillSwitch("Local scanning remains stopped; the latest backend status does not confirm a shutdown.", false);
    }
    return;
  }
  if (message.type === "SCANS_INVALIDATED") {
    if (!message.locked && message.reason === "worker_restart") {
      // Ephemeral worker restart while unlocked: keep UI and active scans undisturbed
      return;
    }
    if (!message.locked && unacknowledgedKill) return;
    if (!message.locked &&
        observedControlGeneration === message.invalidationGeneration && !isTerminated &&
        currentGeneration) return;
    if (message.reason === "worker_restart" &&
        observedControlGeneration === message.invalidationGeneration && currentGeneration &&
        currentGeneration.startsWith(`${message.invalidationGeneration.split(":")[0]}:`)) return;
    if (!acceptControlGeneration(message.invalidationGeneration)) return;
    if ((message.action === "reset_start" || !message.locked) &&
        message.operationId !== pendingReset?.operationId) {
      pendingReset = null;
      resetInProgress = false;
      if (resetSystemBtn) resetSystemBtn.disabled = false;
    }
    if (message.action === "reset_start") ++controlActionSequence;
    if (!message.locked) ++controlActionSequence;
    ++tabInfoSequence;
    abortPendingScan();
    currentGeneration = null;
    if (message.locked) {
      triggerLocalKillSwitch(text(message.reason, "System scanning is locked."), false, message.backendKillConfirmed === true);
    } else {
      isTerminated = false;
      document.body.classList.remove("state-terminated");
      if (killBtn) {
        killBtn.disabled = false;
        killBtn.textContent = "TRIGGER SYSTEM SHUTDOWN";
      }
      if (scanBtn) {
        const label = scanBtn.querySelector(".btn-text");
        if (label) label.textContent = "Scan Current Tab";
      }
      resetUI();
      refreshTabInfo();
    }
    return;
  }
  if (message.type === "TAB_URL_UPDATE") {
    if (message.windowId && (panelWindowId === null || panelWindowId < 0)) {
      panelWindowId = message.windowId;
    }
    refreshTabInfo();
  } else if ((message.type === "TAB_RELOADED" || message.type === "TAB_CLOSED") &&
      currentTabId === message.tabId) {
    refreshTabInfo();
  } else if (message.type === "SCAN_REGISTERED" && message.snapshot &&
      message.snapshot.tabId === currentTabId) {
    const attempt = pendingScan;
    if (attempt && !sameIdentity(attempt.snapshot, message.snapshot)) {
      acceptedIdentity("VALIDATE_SCAN", attempt.snapshot).then((accepted) => {
        if (!accepted && ownsAttempt(attempt)) {
          abortPendingScan();
          resetUI();
          refreshTabInfo();
        }
      }).catch(() => {
        if (ownsAttempt(attempt)) {
          abortPendingScan();
          resetUI();
        }
      });
    } else if (!attempt) {
      refreshTabInfo();
    }
  }
});

// Direct tab lifecycle listeners for zero-latency handling in side panel
if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (tabId === currentTabId && (changeInfo.url || changeInfo.status === "complete")) {
      refreshTabInfo();
    }
  });
}

if (chrome.tabs && chrome.tabs.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    if (tabId === currentTabId) {
      clearTabState();
      refreshTabInfo();
    }
  });
}

if (chrome.tabs && chrome.tabs.onActivated) {
  chrome.tabs.onActivated.addListener(({ windowId }) => {
    // Do not re-pin an established panel to whichever window was activated
    // last; another window's activation is not this panel's context.
    if ((panelWindowId === null || panelWindowId < 0) && windowId >= 0) panelWindowId = windowId;
    refreshTabInfo();
  });
}

// Refresh active tab whenever side panel gains focus or becomes visible
window.addEventListener("focus", () => {
  refreshTabInfo();
});

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") {
    refreshTabInfo();
  }
});

window.addEventListener("pagehide", abortPendingScan);

// Kick off initialization
initTabInfo();
initMailMcp();


// ==========================================================================
// Find your Data Exposure (Client-Side Encrypted Storage & Audit Controller)
// ==========================================================================

const EXPOSURE_STORAGE_KEY = "protex_exposure_vault_v1";
const EXPOSURE_KEY_JWK_STORAGE = "protex_vault_key_jwk_v1";

let activeExposureProfile = null;
let activeUploadedImageDataUrl = "";

// DOM Elements
const exposureFinderSection = document.getElementById("exposureFinderSection");
const vaultStatusBadge = document.getElementById("vaultStatusBadge");
const toggleExposureFormBtn = document.getElementById("toggleExposureFormBtn");
const toggleExposureIcon = document.getElementById("toggleExposureIcon");
const exposureCtaRow = document.getElementById("exposureCtaRow");
const runExposureScanBtn = document.getElementById("runExposureScanBtn");
const exposureTargetSummary = document.getElementById("exposureTargetSummary");
const summaryEmailChip = document.getElementById("summaryEmailChip");
const summaryHandleChip = document.getElementById("summaryHandleChip");

const exposureHourlyStatusBar = document.getElementById("exposureHourlyStatusBar");
const exposureHourlyDesc = document.getElementById("exposureHourlyDesc");
const exposureCycleBadge = document.getElementById("exposureCycleBadge");
const cleanExposureDesc = document.getElementById("cleanExposureDesc");
const cleanRotationPill = document.getElementById("cleanRotationPill");
const cleanRotationText = document.getElementById("cleanRotationText");
const exposureRotationInfo = document.getElementById("exposureRotationInfo");
const exposureRotationText = document.getElementById("exposureRotationText");

const exposureFormDrawer = document.getElementById("exposureFormDrawer");
const exposureProfileForm = document.getElementById("exposureProfileForm");
const exposureNameInput = document.getElementById("exposureName");
const exposureDobInput = document.getElementById("exposureDob");
const exposureEmailInput = document.getElementById("exposureEmail");
const exposureUsernameInput = document.getElementById("exposureUsername");
const exposurePhoneInput = document.getElementById("exposurePhone");
const exposureCardInput = document.getElementById("exposureCard");
const exposureImageInput = document.getElementById("exposureImageInput");
const imagePreviewBox = document.getElementById("imagePreviewBox");
const exposureImageThumb = document.getElementById("exposureImageThumb");
const imageUploadPlaceholder = document.getElementById("imageUploadPlaceholder");
const removeImageBtn = document.getElementById("removeImageBtn");

const collapseExposureBtn = document.getElementById("collapseExposureBtn");
const clearExposureDataBtn = document.getElementById("clearExposureDataBtn");
const saveAndScanExposureBtn = document.getElementById("saveAndScanExposureBtn");

const exposureProgressContainer = document.getElementById("exposureProgressContainer");
const exposureProgressText = document.getElementById("exposureProgressText");
const exposureProgressBar = document.getElementById("exposureProgressBar");

const exposureResultsContainer = document.getElementById("exposureResultsContainer");
const exposureCleanCard = document.getElementById("exposureCleanCard");
const cleanAuditMeta = document.getElementById("cleanAuditMeta");

const exposureAlertCard = document.getElementById("exposureAlertCard");
const exposureRiskBadge = document.getElementById("exposureRiskBadge");
const exposureCountBadge = document.getElementById("exposureCountBadge");
const exposureVerdictText = document.getElementById("exposureVerdictText");
const exposureSummaryText = document.getElementById("exposureSummaryText");
const cardCompromisePill = document.getElementById("cardCompromisePill");
const avatarCompromisePill = document.getElementById("avatarCompromisePill");
const exposureIncidentsList = document.getElementById("exposureIncidentsList");
const exposureFootprintBox = document.getElementById("exposureFootprintBox");
const exposureFootprintTags = document.getElementById("exposureFootprintTags");
const agentRecommendationsCard = document.getElementById("agentRecommendationsCard");
const agentRecList = document.getElementById("agentRecList");

// Web Crypto Suite (AES-256-GCM)
async function getOrCreateVaultKey() {
  try {
    const stored = await chrome.storage.local.get(EXPOSURE_KEY_JWK_STORAGE);
    if (stored && stored[EXPOSURE_KEY_JWK_STORAGE]) {
      return await crypto.subtle.importKey(
        "jwk",
        stored[EXPOSURE_KEY_JWK_STORAGE],
        { name: "AES-GCM" },
        true,
        ["encrypt", "decrypt"]
      );
    }
  } catch (err) {
    console.debug("Existing vault key lookup failed; generating new key:", err);
  }

  const newKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
  const exported = await crypto.subtle.exportKey("jwk", newKey);
  await chrome.storage.local.set({ [EXPOSURE_KEY_JWK_STORAGE]: exported });
  return newKey;
}

async function encryptVaultData(profileObj) {
  const key = await getOrCreateVaultKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(JSON.stringify(profileObj));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoded
  );
  return {
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(ciphertext)),
    updatedAt: Date.now()
  };
}

async function decryptVaultData(bundle) {
  if (!bundle || !Array.isArray(bundle.iv) || !Array.isArray(bundle.data)) return null;
  const key = await getOrCreateVaultKey();
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(bundle.iv) },
    key,
    new Uint8Array(bundle.data)
  );
  return JSON.parse(new TextDecoder().decode(decrypted));
}

// Vault Management
async function loadExposureVault() {
  try {
    const stored = await chrome.storage.local.get(EXPOSURE_STORAGE_KEY);
    const bundle = stored && stored[EXPOSURE_STORAGE_KEY];
    if (bundle) {
      activeExposureProfile = await decryptVaultData(bundle);
    } else {
      activeExposureProfile = null;
    }
  } catch (err) {
    console.error("Failed to load or decrypt exposure vault:", err);
    activeExposureProfile = null;
  }

  updateProfileUIState();
}

function updateProfileUIState() {
  if (activeExposureProfile) {
    if (exposureNameInput) exposureNameInput.value = activeExposureProfile.name || "";
    if (exposureDobInput) exposureDobInput.value = activeExposureProfile.dob || "";
    if (exposureEmailInput) exposureEmailInput.value = activeExposureProfile.email || "";
    if (exposureUsernameInput) exposureUsernameInput.value = activeExposureProfile.username || "";
    if (exposurePhoneInput) exposurePhoneInput.value = activeExposureProfile.phone || "";
    if (exposureCardInput) exposureCardInput.value = activeExposureProfile.card || "";

    if (activeExposureProfile.image) {
      activeUploadedImageDataUrl = activeExposureProfile.image;
      if (exposureImageThumb) {
        exposureImageThumb.src = activeUploadedImageDataUrl;
        exposureImageThumb.classList.remove("hidden");
      }
      if (imageUploadPlaceholder) imageUploadPlaceholder.classList.add("hidden");
      if (removeImageBtn) removeImageBtn.classList.remove("hidden");
    } else {
      resetImageThumbnail();
    }

    if (summaryEmailChip) {
      summaryEmailChip.textContent = activeExposureProfile.email || "No email set";
      summaryEmailChip.classList.toggle("active-chip", Boolean(activeExposureProfile.email));
    }
    if (summaryHandleChip) {
      summaryHandleChip.textContent = activeExposureProfile.username ? `@${activeExposureProfile.username}` : "No handle set";
      summaryHandleChip.classList.toggle("active-chip", Boolean(activeExposureProfile.username));
    }

    // When a profile exists, collapse drawer by default
    if (exposureFormDrawer) exposureFormDrawer.classList.add("hidden");
    if (exposureCtaRow) exposureCtaRow.classList.remove("hidden");
  } else {
    // Fresh setup: show drawer to guide user
    if (summaryEmailChip) {
      summaryEmailChip.textContent = "Vault unconfigured";
      summaryEmailChip.classList.remove("active-chip");
    }
    if (summaryHandleChip) {
      summaryHandleChip.textContent = "Click ⚙️ to configure";
      summaryHandleChip.classList.remove("active-chip");
    }
    if (exposureFormDrawer) exposureFormDrawer.classList.remove("hidden");
  }
}

function resetImageThumbnail() {
  activeUploadedImageDataUrl = "";
  if (exposureImageThumb) {
    exposureImageThumb.src = "";
    exposureImageThumb.classList.add("hidden");
  }
  if (imageUploadPlaceholder) imageUploadPlaceholder.classList.remove("hidden");
  if (removeImageBtn) removeImageBtn.classList.add("hidden");
  if (exposureImageInput) exposureImageInput.value = "";
}

async function saveExposureProfile(andScan = false) {
  const profile = {
    name: (exposureNameInput?.value || "").trim(),
    dob: (exposureDobInput?.value || "").trim(),
    email: (exposureEmailInput?.value || "").trim(),
    username: (exposureUsernameInput?.value || "").trim(),
    phone: (exposurePhoneInput?.value || "").trim(),
    card: (exposureCardInput?.value || "").trim(),
    image: activeUploadedImageDataUrl || ""
  };

  if (!profile.email && !profile.username && !profile.name && !profile.card) {
    alert("Please provide at least an Email, Username, or Card number to audit data exposure.");
    return;
  }

  try {
    const encryptedBundle = await encryptVaultData(profile);
    await chrome.storage.local.set({ [EXPOSURE_STORAGE_KEY]: encryptedBundle });
    activeExposureProfile = profile;
    updateProfileUIState();
    chrome.runtime.sendMessage({ type: "SYNC_HOURLY_EXPOSURE", immediateIfDue: isAgentModeEnabled }).catch(() => {});
    updateHourlyStatusUI();

    if (exposureFormDrawer) exposureFormDrawer.classList.add("hidden");
    if (exposureCtaRow) exposureCtaRow.classList.remove("hidden");

    if (andScan) {
      handleRunExposureAudit();
    }
  } catch (err) {
    console.error("Failed to encrypt and store profile:", err);
    alert(`Encryption error: ${err.message || err}`);
  }
}

async function clearExposureVault() {
  if (!confirm("Are you sure you want to completely erase your encrypted exposure profile from this device?")) {
    return;
  }
  await chrome.storage.local.remove([
    EXPOSURE_STORAGE_KEY,
    EXPOSURE_KEY_JWK_STORAGE,
    "protex_latest_exposure_results",
    "protex_exposure_hour_cycle",
    "protex_exposure_last_run_timestamp"
  ]);
  activeExposureProfile = null;
  resetImageThumbnail();
  if (exposureProfileForm) exposureProfileForm.reset();
  if (exposureResultsContainer) exposureResultsContainer.classList.add("hidden");
  updateProfileUIState();
  chrome.runtime.sendMessage({ type: "SYNC_HOURLY_EXPOSURE", immediateIfDue: false }).catch(() => {});
  updateHourlyStatusUI();
}

async function updateHourlyStatusUI() {
  if (!exposureHourlyStatusBar) return;

  try {
    const stored = await chrome.storage.local.get([
      AGENT_MODE_STORAGE_KEY,
      EXPOSURE_STORAGE_KEY,
      "protex_exposure_hour_cycle",
      "protex_exposure_last_run_timestamp"
    ]);

    const isAgentOn = stored[AGENT_MODE_STORAGE_KEY] === true;
    const hasVault = Boolean(stored[EXPOSURE_STORAGE_KEY]);

    if (isAgentOn && hasVault) {
      exposureHourlyStatusBar.classList.remove("hidden");

      const cycle = Number.isInteger(stored.protex_exposure_hour_cycle) ? stored.protex_exposure_hour_cycle : 0;
      if (exposureCycleBadge) {
        exposureCycleBadge.textContent = `CYCLE ${(cycle % 5) + 1}`;
      }

      const lastRun = stored.protex_exposure_last_run_timestamp;
      if (exposureHourlyDesc) {
        if (lastRun) {
          const elapsedMin = Math.floor((Date.now() - lastRun) / (60 * 1000));
          const remainingMin = Math.max(0, 60 - elapsedMin);
          exposureHourlyDesc.textContent = remainingMin > 0 
            ? `Next rotating vector scan in ~${remainingMin}m` 
            : "Next rotating vector scan due now";
        } else {
          exposureHourlyDesc.textContent = "Next rotating vector scan in ~60m";
        }
      }
    } else {
      exposureHourlyStatusBar.classList.add("hidden");
    }
  } catch (err) {
    console.debug("Failed to update hourly status UI:", err);
  }
}

function toggleExposureDrawer() {
  if (!exposureFormDrawer) return;
  const isHidden = exposureFormDrawer.classList.contains("hidden");
  if (isHidden) {
    exposureFormDrawer.classList.remove("hidden");
    if (toggleExposureIcon) toggleExposureIcon.textContent = "▲";
  } else {
    exposureFormDrawer.classList.add("hidden");
    if (toggleExposureIcon) toggleExposureIcon.textContent = "⚙️";
  }
}

// Image File Input Handler
function handleImageFileSelected(event) {
  const file = event.target.files && event.target.files[0];
  if (!file) return;

  if (file.size > 2 * 1024 * 1024) {
    alert("Image file size exceeds 2MB limit. Please select a smaller photo.");
    return;
  }

  const reader = new FileReader();
  reader.onload = (e) => {
    activeUploadedImageDataUrl = e.target.result;
    if (exposureImageThumb) {
      exposureImageThumb.src = activeUploadedImageDataUrl;
      exposureImageThumb.classList.remove("hidden");
    }
    if (imageUploadPlaceholder) imageUploadPlaceholder.classList.add("hidden");
    if (removeImageBtn) removeImageBtn.classList.remove("hidden");
  };
  reader.readAsDataURL(file);
}

// Audit Execution & In-Section Live Results
async function handleRunExposureAudit() {
  if (!activeExposureProfile) {
    if (exposureFormDrawer) exposureFormDrawer.classList.remove("hidden");
    return;
  }

  // Parse card BIN and last 4
  let cardBin = "";
  let cardLast4 = "";
  if (activeExposureProfile.card) {
    const rawDigits = activeExposureProfile.card.replace(/\D/g, "");
    if (rawDigits.length >= 6) cardBin = rawDigits.slice(0, 6);
    if (rawDigits.length >= 4) cardLast4 = rawDigits.slice(-4);
  }

  // Calculate image hash if photo is provided
  let imageHash = "";
  if (activeUploadedImageDataUrl) {
    try {
      const imgBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(activeUploadedImageDataUrl));
      imageHash = Array.from(new Uint8Array(imgBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    } catch {}
  }

  // Get active hour cycle
  let hourCycle = 0;
  try {
    const storedCycle = await chrome.storage.local.get("protex_exposure_hour_cycle");
    if (Number.isInteger(storedCycle?.protex_exposure_hour_cycle)) {
      hourCycle = storedCycle.protex_exposure_hour_cycle;
    }
  } catch {}

  // Setup UI for Scanning State
  if (exposureProgressContainer) exposureProgressContainer.classList.remove("hidden");
  if (exposureResultsContainer) exposureResultsContainer.classList.add("hidden");
  if (runExposureScanBtn) runExposureScanBtn.disabled = true;

  const steps = [
    "Querying dark web breach archives & paste dumps...",
    "Scanning public developer & social platform handles...",
    "Auditing financial card leak indicators & avatar networks...",
    "Agent evaluating composite exposure evidence..."
  ];
  let stepIdx = 0;
  const stepTimer = setInterval(() => {
    stepIdx = (stepIdx + 1) % steps.length;
    if (exposureProgressText) exposureProgressText.textContent = steps[stepIdx];
  }, 1200);

  try {
    const response = await fetch(`${API_BASE_URL}/v2/exposure/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: activeExposureProfile.name || "",
        dob: activeExposureProfile.dob || "",
        email: activeExposureProfile.email || "",
        username: activeExposureProfile.username || "",
        phone: activeExposureProfile.phone || "",
        card_bin: cardBin,
        card_last4: cardLast4,
        image_hash: imageHash,
        hour_cycle: hourCycle
      })
    });

    clearInterval(stepTimer);

    if (!response.ok) {
      const errData = await response.json().catch(() => ({}));
      throw new Error(errData?.detail || `Audit endpoint returned status ${response.status}`);
    }

    const data = await response.json();
    const nextCycle = hourCycle + 1;
    const now = Date.now();

    await chrome.storage.local.set({
      protex_latest_exposure_results: data,
      protex_exposure_hour_cycle: nextCycle,
      protex_exposure_last_run_timestamp: now
    });

    renderExposureResults(data);
    updateHourlyStatusUI();
    loadDashboardTraces();
  } catch (err) {
    clearInterval(stepTimer);
    console.error("Exposure audit execution failed:", err);
    if (exposureProgressContainer) exposureProgressContainer.classList.add("hidden");
    if (exposureResultsContainer) exposureResultsContainer.classList.remove("hidden");
    if (exposureCleanCard) exposureCleanCard.classList.add("hidden");
    if (exposureAlertCard) {
      exposureAlertCard.classList.remove("hidden");
      if (exposureRiskBadge) {
        exposureRiskBadge.className = "badge badge-neutral";
        exposureRiskBadge.textContent = "AUDIT FAILED";
      }
      if (exposureVerdictText) exposureVerdictText.textContent = "Service Unavailable";
      if (exposureSummaryText) exposureSummaryText.textContent = `Could not connect to exposure audit engine: ${err.message || err}`;
    }
  } finally {
    if (exposureProgressContainer) exposureProgressContainer.classList.add("hidden");
    if (runExposureScanBtn) runExposureScanBtn.disabled = false;
  }
}

function renderExposureResults(data) {
  if (!exposureResultsContainer || !data) return;
  exposureResultsContainer.classList.remove("hidden");

  // Update hourly cycle badge
  if (exposureCycleBadge && data.hour_cycle !== undefined) {
    exposureCycleBadge.textContent = `CYCLE ${(data.hour_cycle % 5) + 1}`;
  }

  if (data.safe === true) {
    // Clean Safe State
    if (exposureCleanCard) exposureCleanCard.classList.remove("hidden");
    if (exposureAlertCard) exposureAlertCard.classList.add("hidden");
    if (cleanAuditMeta && Array.isArray(data.checked_targets)) {
      cleanAuditMeta.textContent = `Audited ${data.checked_targets.join(" • ")} against verified breach ledgers and public OSINT corpuses.`;
    }
    if (cleanExposureDesc && data.hourly_rotation_info) {
      cleanExposureDesc.textContent = data.hourly_rotation_info;
    }
    if (cleanRotationPill) {
      if (data.cycle_theme) {
        cleanRotationPill.classList.remove("hidden");
        if (cleanRotationText) cleanRotationText.textContent = `Vector Focus: ${data.cycle_theme}`;
      } else {
        cleanRotationPill.classList.add("hidden");
      }
    }
    return;
  }

  // Exposure Found State
  if (exposureCleanCard) exposureCleanCard.classList.add("hidden");
  if (exposureAlertCard) exposureAlertCard.classList.remove("hidden");

  // Hourly Vector Focus Pill
  if (exposureRotationInfo) {
    if (data.cycle_theme) {
      exposureRotationInfo.classList.remove("hidden");
      if (exposureRotationText) {
        exposureRotationText.textContent = `Hourly Vector Focus: ${data.cycle_theme}`;
      }
    } else {
      exposureRotationInfo.classList.add("hidden");
    }
  }

  if (data.overall_risk === "HIGH" || data.overall_risk === "CRITICAL" || (Number.isInteger(data.total_breaches) && data.total_breaches > 0)) {
    chrome.runtime.sendMessage({
      type: "TRIGGER_STARLIGHT_ALERT",
      tabId: currentTabId,
      threats: {
        hasCriticalPolicy: false,
        hasCriticalBreach: true,
        breachReason: data.verdict || `${data.total_breaches || 1} personal breach incident(s) with exposed credentials.`,
        hasCanary: false,
        riskLevel: data.overall_risk || "HIGH",
        platformName: "Personal Identity Exposure",
        targetUrl: currentUrl || "",
        policyUrl: ""
      }
    }).catch(() => {});
  }

  // Risk Badge
  if (exposureRiskBadge) {
    exposureRiskBadge.textContent = `${data.overall_risk} RISK`;
    if (data.overall_risk === "CRITICAL") {
      exposureRiskBadge.className = "badge badge-critical";
    } else if (data.overall_risk === "HIGH") {
      exposureRiskBadge.className = "badge badge-warning";
    } else {
      exposureRiskBadge.className = "badge badge-neutral";
    }
  }

  // Count Badge
  if (exposureCountBadge) {
    exposureCountBadge.textContent = `${data.total_breaches} ${data.total_breaches === 1 ? "Breach" : "Breaches"}, ${data.total_pastes} Pastes`;
  }

  // Verdict & Summary
  if (exposureVerdictText) exposureVerdictText.textContent = data.verdict || "Data Exposure Detected";
  if (exposureSummaryText) exposureSummaryText.textContent = data.summary || "";

  // Financial Warning Pill
  if (cardCompromisePill) {
    if (data.financial && data.financial.compromised_in_breaches) {
      cardCompromisePill.classList.remove("hidden");
      const cardBrand = data.financial.brand || "Payment";
      const cardEnding = data.financial.last4 ? ` ending in ${data.financial.last4}` : "";
      const sourceBreaches = (data.financial.compromised_breach_names || []).join(", ");
      cardCompromisePill.textContent = `💳 ${cardBrand} card${cardEnding} indicators leaked in: ${sourceBreaches || "historical breaches"}`;
    } else {
      cardCompromisePill.classList.add("hidden");
    }
  }

  // Avatar Footprint Pill
  if (avatarCompromisePill) {
    if (data.avatar && data.avatar.avatar_found) {
      avatarCompromisePill.classList.remove("hidden");
    } else {
      avatarCompromisePill.classList.add("hidden");
    }
  }

  // Render Breaches List
  if (exposureIncidentsList) {
    exposureIncidentsList.replaceChildren();
    const breaches = Array.isArray(data.breaches) ? data.breaches : [];
    if (breaches.length === 0) {
      exposureIncidentsList.appendChild(textNode("div", "No specific breach incidents recorded.", "text-muted font-mono text-xs"));
    } else {
      breaches.forEach((b) => {
        const row = document.createElement("div");
        row.className = "incident-row";

        const header = document.createElement("div");
        header.className = "incident-header";

        const title = textNode("span", b.breach || "Unknown Incident", "incident-title");
        const year = textNode("span", b.year ? `Year ${b.year}` : "", "incident-year");
        header.append(title, year);

        const tagsRow = document.createElement("div");
        tagsRow.className = "incident-tags";
        const tags = Array.isArray(b.data_classes) ? b.data_classes : [];
        tags.forEach((tag) => {
          const pill = textNode("span", tag, "incident-tag-pill");
          const lower = tag.toLowerCase();
          if (lower.includes("password") || lower.includes("credit card") || lower.includes("bank") || lower.includes("financial")) {
            pill.classList.add("tag-sensitive");
          }
          tagsRow.appendChild(pill);
        });

        row.append(header, tagsRow);
        if (b.details) {
          const desc = textNode("div", b.details.slice(0, 160) + (b.details.length > 160 ? "..." : ""), "text-xs text-muted");
          desc.style.lineHeight = "1.35";
          row.appendChild(desc);
        }
        exposureIncidentsList.appendChild(row);
      });
    }
  }

  // Render OSINT Footprints
  if (exposureFootprintBox && exposureFootprintTags) {
    exposureFootprintTags.replaceChildren();
    const footprints = Array.isArray(data.footprints) ? data.footprints : [];
    if (footprints.length === 0) {
      exposureFootprintBox.classList.add("hidden");
    } else {
      exposureFootprintBox.classList.remove("hidden");
      footprints.forEach((f) => {
        const a = document.createElement("a");
        a.className = "footprint-link-pill";
        a.href = f.url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = `🔗 ${f.platform}`;
        exposureFootprintTags.appendChild(a);
      });
    }
  }

  // Render Agent Directives
  if (agentRecommendationsCard && agentRecList) {
    agentRecList.replaceChildren();
    const recs = Array.isArray(data.agent_recommendations) ? data.agent_recommendations : [];
    if (recs.length === 0) {
      agentRecommendationsCard.classList.add("hidden");
    } else {
      agentRecommendationsCard.classList.remove("hidden");
      recs.forEach((rec) => {
        agentRecList.appendChild(textNode("li", rec));
      });
    }
  }
}

// Wire Event Listeners for Exposure Finder
function initExposureFinder() {
  if (toggleExposureFormBtn) toggleExposureFormBtn.addEventListener("click", toggleExposureDrawer);
  if (collapseExposureBtn) collapseExposureBtn.addEventListener("click", toggleExposureDrawer);
  if (saveAndScanExposureBtn) saveAndScanExposureBtn.addEventListener("click", () => saveExposureProfile(true));
  if (clearExposureDataBtn) clearExposureDataBtn.addEventListener("click", clearExposureVault);
  if (runExposureScanBtn) runExposureScanBtn.addEventListener("click", handleRunExposureAudit);

  if (exposureImageInput) exposureImageInput.addEventListener("change", handleImageFileSelected);
  if (removeImageBtn) removeImageBtn.addEventListener("click", resetImageThumbnail);

  // Load vault state
  loadExposureVault();

  // Load cached exposure results if available
  chrome.storage.local.get("protex_latest_exposure_results").then((res) => {
    if (res && res.protex_latest_exposure_results) {
      renderExposureResults(res.protex_latest_exposure_results);
    }
  }).catch(() => {});
  updateHourlyStatusUI();
}

// Ensure initExposureFinder is called
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initExposureFinder);
} else {
  initExposureFinder();
}
