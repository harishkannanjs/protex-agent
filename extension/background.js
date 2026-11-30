// Protex Background Service Worker (Manifest V3)
// A new worker epoch deliberately makes all identities from a previous worker unknown.
const workerEpoch = crypto.randomUUID();
let generationCounter = 0;
let invalidationCounter = 0;
let invalidationGeneration = `${workerEpoch}:control:0`;
let scansLocked = false;
let backendKillConfirmed = false;
let lockReason = "";
const tabStates = new Map();
const tabScanStore = new Map();
const windowRevisions = new Map();
const activeQuerySequences = new Map();
let persistence = Promise.resolve();
const controlReady = restoreControlLock();

async function restoreControlLock() {
  try {
    const stored = await chrome.storage.local.get("protexControlLock");
    const control = stored.protexControlLock;
    if (control && control.locked === true) {
      scansLocked = true;
      lockReason = typeof control.reason === "string" ? control.reason : "System scanning is locked.";
      backendKillConfirmed = control.backendKillConfirmed === true;
    } else {
      scansLocked = false;
      lockReason = "";
      backendKillConfirmed = false;
    }
  } catch {
    scansLocked = false;
    backendKillConfirmed = false;
  }
}

function persistControl(control) {
  const write = persistence.then(() => chrome.storage.local.set({ protexControlLock: control }));
  persistence = write.catch(() => {});
  return write;
}

chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((error) => console.error("Error enabling side panel on action click:", error));

function broadcast(message) {
  chrome.runtime.sendMessage(message).catch(() => {});
}

function nextGeneration() {
  return `${workerEpoch}:${++generationCounter}`;
}

function stateFor(tabId) {
  if (!tabStates.has(tabId)) {
    tabStates.set(tabId, {
      navigationGeneration: nextGeneration(), url: null, loading: false,
      latest: null, requestIds: new Set()
    });
  }
  return tabStates.get(tabId);
}

function revisionFor(windowId) {
  return windowRevisions.get(windowId) || 0;
}

function advanceWindow(windowId) {
  windowRevisions.set(windowId, revisionFor(windowId) + 1);
}

function invalidateTab(tabId, url = null, loading = false) {
  const state = stateFor(tabId);
  state.navigationGeneration = nextGeneration();
  state.url = url;
  state.loading = loading;
  state.latest = null;
  state.requestIds.clear();
  tabScanStore.delete(tabId);
  return state;
}

function sameIdentity(left, right) {
  return Boolean(left && right && left.requestId === right.requestId &&
    left.tabId === right.tabId && left.requestedUrl === right.requestedUrl &&
    left.navigationGeneration === right.navigationGeneration);
}

function registered(snapshot) {
    const state = snapshot && tabStates.get(snapshot.tabId);
  return Boolean(!scansLocked && state && !state.loading &&
    state.url === snapshot.requestedUrl &&
    state.navigationGeneration === snapshot.navigationGeneration &&
    sameIdentity(state.latest, snapshot));
}

function validTarget(url) {
  try {
    return ["http:", "https:"].includes(new URL(url).protocol);
  } catch {
    return false;
  }
}

function observeTab(tab) {
  let state = stateFor(tab.id);
  // Cover URL changes observed through queries even if no onUpdated was seen yet.
  if ((state.url !== null && state.url !== tab.url) ||
      (tab.status === "loading" && !state.loading)) {
    state = invalidateTab(tab.id, tab.url || "", tab.status === "loading");
  }
  state.url = tab.url || "";
  state.loading = tab.status === "loading";
  return state;
}

async function currentTabInfo(windowId) {
  let targetWindowId = windowId;
  const supplied = windowId !== undefined && windowId !== null;
  // Fall back to the last-focused window only when the caller supplies none.
  // An explicitly supplied invalid/negative ID is an error, never a hint to
  // substitute a different window's active tab.
  if (!supplied) {
    try {
      const win = await chrome.windows.getLastFocused();
      if (win && win.id >= 0) targetWindowId = win.id;
    } catch {}
  }

  if (!Number.isInteger(targetWindowId) || targetWindowId < 0) {
    throw new Error("A browser window must be identified before scanning.");
  }
  const revision = revisionFor(targetWindowId);
  const control = invalidationGeneration;
  const [tab] = await chrome.tabs.query({ active: true, windowId: targetWindowId });
  if (revision !== revisionFor(targetWindowId) || control !== invalidationGeneration) {
    throw new Error("Active tab query was superseded.");
  }

  if (!tab) {
    return {
      windowId: targetWindowId,
      tabId: null,
      url: "",
      title: "",
      navigationGeneration: null,
      loading: false,
      resultIdentity: null,
      scanResult: null,
      scansLocked,
      backendKillConfirmed,
      lockReason,
      invalidationGeneration
    };
  }

  const state = observeTab(tab);
  const cached = tabScanStore.get(tab.id);
  // A v2 payload carries its own request identity; a legacy payload carries
  // none. Either way it is usable only while its registered snapshot is latest.
  const belongs = cached && cached.data && (typeof cached.data.request_id === "string" ?
    (cached.data.request_id === cached.snapshot.requestId &&
      cached.data.requested_url === cached.snapshot.requestedUrl) : true);
  const usable = cached && registered(cached.snapshot) && !state.loading && belongs;
  return {
    windowId: tab.windowId,
    tabId: tab.id,
    url: tab.url || "",
    title: tab.title || "",
    navigationGeneration: state.navigationGeneration,
    loading: tab.status === "loading",
    resultIdentity: usable ? cached.snapshot : null,
    scanResult: usable ? cached.data : null,
    scansLocked,
    backendKillConfirmed,
    lockReason,
    invalidationGeneration
  };
}

async function notifyActiveTabUrl(windowId) {
  const sequence = (activeQuerySequences.get(windowId) || 0) + 1;
  activeQuerySequences.set(windowId, sequence);
  const revision = revisionFor(windowId);
  const control = invalidationGeneration;
  try {
    const info = await currentTabInfo(windowId);
    if (activeQuerySequences.get(windowId) !== sequence ||
        revision !== revisionFor(windowId) || control !== invalidationGeneration) return;
    broadcast({ type: "TAB_URL_UPDATE", ...info });
  } catch {
    // A newer activation/navigation owns the next notification.
  }
}

async function validateScan(snapshot, windowId) {
  if (!registered(snapshot) || !Number.isInteger(windowId) || windowId < 0) return false;
  const revision = revisionFor(windowId);
  try {
    const tab = await chrome.tabs.get(snapshot.tabId);
    return registered(snapshot) && revision === revisionFor(windowId) &&
      tab.windowId === windowId && tab.active && tab.status !== "loading" &&
      tab.url === snapshot.requestedUrl;
  } catch {
    return false;
  }
}

async function beginScan(message) {
  const input = message.snapshot;
  if (!input || typeof input.requestId !== "string" || !input.requestId ||
      !Number.isInteger(input.tabId) || !validTarget(input.requestedUrl) || scansLocked) {
    return { accepted: false, error: "Scan registration unavailable." };
  }
  let state = tabStates.get(input.tabId);
  if (!state) {
    state = stateFor(input.tabId);
  }
  state.url = input.requestedUrl;
  state.loading = false;

  const snapshot = Object.freeze({
    requestId: input.requestId,
    tabId: input.tabId,
    requestedUrl: input.requestedUrl,
    navigationGeneration: state.navigationGeneration
  });
  state.requestIds.add(snapshot.requestId);
  state.latest = snapshot;
  broadcast({ type: "SCAN_REGISTERED", snapshot, windowId: message.windowId });
  return { accepted: true, snapshot };
}

async function invalidateScans(message) {
  // A late reset must not undo a kill that happened while /reset was in flight.
  if ((message.locked === false || message.expectedInvalidationGeneration !== undefined) &&
      message.expectedInvalidationGeneration !== invalidationGeneration) {
    return { accepted: false, error: "System state changed during reset." };
  }
  const locked = message.locked !== false;
  const confirmed = locked && message.backendKillConfirmed === true;
  lockReason = message.reason || "System state changed.";
  // Lock immediately; an unlock is not usable until persistence succeeds.
  scansLocked = true;
  backendKillConfirmed = confirmed;
  invalidationGeneration = `${workerEpoch}:control:${++invalidationCounter}`;
  const generation = invalidationGeneration;
  for (const [tabId, state] of tabStates) {
    invalidateTab(tabId, state.url, state.loading);
  }
  tabScanStore.clear();
  try {
    await persistControl({ locked, reason: lockReason });
  } catch {
    if (generation === invalidationGeneration) {
      broadcast({ type: "SCANS_INVALIDATED", locked: true, backendKillConfirmed: false,
        reason: "Local scanning stopped; lock persistence failed. Backend state is unconfirmed.", invalidationGeneration });
    }
    return { accepted: false, error: "Control state could not be persisted; scanning remains locked." };
  }
  if (generation !== invalidationGeneration) return { accepted: false, error: "System state changed during persistence." };
  scansLocked = locked;
  broadcast({ type: "SCANS_INVALIDATED", locked: scansLocked,
    reason: message.reason || "System state changed.", backendKillConfirmed, invalidationGeneration,
    action: message.action === "reset_start" ? "reset_start" : "lock_state_changed",
    operationId: typeof message.operationId === "string" ? message.operationId : null });
  return { accepted: true, locked: scansLocked, invalidationGeneration };
}

chrome.tabs.onActivated.addListener(({ tabId, windowId }) => {
  advanceWindow(windowId);
  notifyActiveTabUrl(windowId);
  chrome.tabs.get(tabId).then(tab => {
    if (tab && tab.url && tab.status === "complete") {
      handleBackgroundAgentScan(tab.id, tab.url, windowId);
    }
  }).catch(() => {});
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const navigation = changeInfo.status === "loading" || typeof changeInfo.url === "string";
  if (navigation) {
    if (tab.active) advanceWindow(tab.windowId);
    const state = invalidateTab(tabId, changeInfo.url || tab.url || "",
      changeInfo.status === "loading" || tab.status === "loading");
    broadcast({ type: "TAB_RELOADED", tabId, windowId: tab.windowId,
      navigationGeneration: state.navigationGeneration });
  } else if (changeInfo.status === "complete") {
    stateFor(tabId).loading = false;
    if (tab.active) advanceWindow(tab.windowId);
  }
  if (tab.active && (navigation || changeInfo.status === "complete")) {
    notifyActiveTabUrl(tab.windowId);
  }
  if (tab.active && (changeInfo.status === "complete" || tab.status === "complete") && tab.url) {
    handleBackgroundAgentScan(tabId, tab.url, tab.windowId);
  }
});

chrome.tabs.onRemoved.addListener((tabId, removeInfo) => {
  tabStates.delete(tabId);
  tabScanStore.delete(tabId);
  advanceWindow(removeInfo.windowId);
  broadcast({ type: "TAB_CLOSED", tabId, windowId: removeInfo.windowId });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object") return false;

  if (message.type === "OPEN_SIDEPANEL_COMMAND") {
    if (chrome.sidePanel && typeof chrome.sidePanel.open === "function") {
      const winId = (sender.tab && Number.isInteger(sender.tab.windowId) && sender.tab.windowId >= 0)
        ? sender.tab.windowId : (Number.isInteger(message.windowId) ? message.windowId : undefined);
      if (winId !== undefined) {
        chrome.sidePanel.open({ windowId: winId }).catch(() => {
          if (sender.tab?.id) chrome.sidePanel.open({ tabId: sender.tab.id }).catch(() => {});
        });
      }
    }
    sendResponse({ success: true });
    return true;
  }

  if (message.type === "TRIGGER_STARLIGHT_ALERT") {
    notifyTabWithStarlightAlert(message.tabId, message.threats).then(() => {
      sendResponse({ success: true });
    }).catch(() => {
      sendResponse({ success: false });
    });
    return true;
  }

  if (message.type === "SYNC_HOURLY_EXPOSURE") {
    syncHourlyExposureAlarm(message.immediateIfDue === true).then(() => {
      sendResponse({ success: true });
    }).catch((err) => {
      sendResponse({ success: false, error: err.message });
    });
    return true;
  }

  if (message.type === "TRIGGER_HOURLY_EXPOSURE_NOW") {
    triggerHourlyExposureScan(message.forcedCycle).then((result) => {
      sendResponse({ success: Boolean(result), data: result });
    }).catch((err) => {
      sendResponse({ success: false, error: err.message });
    });
    return true;
  }

  if (message.type === "GET_HOURLY_EXPOSURE_STATUS") {
    (async () => {
      const alarm = await chrome.alarms.get(HOURLY_EXPOSURE_ALARM);
      const stored = await chrome.storage.local.get([
        EXPOSURE_CYCLE_STORAGE_KEY,
        EXPOSURE_LAST_RUN_TIMESTAMP_KEY,
        EXPOSURE_LAST_RESULTS_KEY
      ]);
      return {
        alarmActive: Boolean(alarm),
        hourCycle: stored[EXPOSURE_CYCLE_STORAGE_KEY] || 0,
        lastRunTimestamp: stored[EXPOSURE_LAST_RUN_TIMESTAMP_KEY] || null,
        latestResults: stored[EXPOSURE_LAST_RESULTS_KEY] || null
      };
    })().then(sendResponse).catch(() => sendResponse({ error: "Failed to get hourly status" }));
    return true;
  }

  if (!["GET_CURRENT_TAB", "BEGIN_SCAN", "VALIDATE_SCAN",
    "SAVE_SCAN_RESULT", "INVALIDATE_SCANS", "RECONCILE_BACKEND_CLEAR"].includes(message.type)) return false;

  (async () => {
    await controlReady;
    if (message.type === "GET_CURRENT_TAB") return currentTabInfo(message.windowId);
    if (message.type === "BEGIN_SCAN") return beginScan(message);
    if (message.type === "INVALIDATE_SCANS") return invalidateScans(message);
    if (message.type === "RECONCILE_BACKEND_CLEAR") {
      if (message.expectedInvalidationGeneration !== invalidationGeneration) return { accepted: false };
      backendKillConfirmed = false;
      broadcast({ type: "BACKEND_CONFIRMATION_CLEARED", invalidationGeneration });
      return { accepted: true };
    }
    const snapshot = message.snapshot;
    if (message.type === "SAVE_SCAN_RESULT") {
      const data = message.data;
      if (snapshot && snapshot.tabId) {
        tabScanStore.set(snapshot.tabId, { snapshot, data });
      }
      broadcast({ type: "SCAN_RESULT_SAVED", snapshot });
      return { accepted: true, snapshot };
    }
    const revision = revisionFor(message.windowId);
    const accepted = await validateScan(snapshot, message.windowId);
    if (!accepted || !registered(snapshot) || revision !== revisionFor(message.windowId)) {
      return { accepted: false };
    }
    return { accepted: true, snapshot: tabStates.get(snapshot.tabId)?.latest || snapshot };
  })().then(sendResponse).catch(() => {
    sendResponse({ accepted: false, error: "Browser state unavailable; scan rejected." });
  });
  return true;
});

// Only broadcast invalidation if scanning was actually restored in a locked state
controlReady.then(() => {
  if (scansLocked) {
    broadcast({
      type: "SCANS_INVALIDATED",
      locked: true,
      backendKillConfirmed,
      reason: lockReason || "worker_restart",
      invalidationGeneration
    });
  }
});

// Automatic monitoring is an isolated module: it never reads or writes the
// manual scan identity store above and only shares the persisted control lock.
// A backend kill detected by monitoring must still lock the manual controls,
// even when the side panel (the usual /traces poller) is closed.
async function onMonitorBackendKill(status) {
  if (backendKillConfirmed) return;
  const generation = typeof status?.kill_switch_generation === "string" ? status.kill_switch_generation : "unknown";
  const result = await invalidateScans({
    locked: true,
    reason: `Backend emergency stop confirmed by monitoring (generation ${generation}).`,
    backendKillConfirmed: true
  });
  if (!result?.accepted) throw new Error(result?.error || "Backend stop could not be persisted locally.");
}
// ==========================================================================
// Autonomous Agent Mode Scanner & Starlight In-Page Notifier (MV3 Background)
// Active even when side panel is closed. Scans visited pages when Agent Mode
// is ON, evaluates for critical policy liabilities or breach exposures, and
// displays the Starlight theme overlay notification on whatever tab user is on.
// ==========================================================================

const AGENT_MODE_STORAGE_KEY = "protex_agent_mode_enabled";
const AGENT_MODE_DAILY_KEY = "protex_agent_daily_scans";
const bgAgentDebounceTimers = new Map();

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
  nytimes: "The New York Times"
};

const TWO_PART_TLDS = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
  "co.jp", "ne.jp", "co.in", "net.in", "org.in", "gov.in", "com.br",
  "com.sg", "com.mx", "co.nz", "co.za", "com.tw", "com.cn"
]);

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

function detectCriticalThreats(data) {
  if (!data || typeof data !== "object") return null;

  let hasCriticalPolicy = false;
  let policyReason = "";
  let hasCriticalBreach = false;
  let breachReason = "";
  let hasCanary = false;

  // 1. Policy Risk Evaluation
  const riskLevel = typeof data.risk_level === "string" ? data.risk_level.toUpperCase().trim() : "";
  const policyVerdict = typeof data.policy_verdict === "string" ? data.policy_verdict.trim() : "";
  const rawPolicy = typeof data.policy_risk === "string" ? data.policy_risk.trim() : "";

  if (riskLevel === "HIGH" || riskLevel === "CRITICAL") {
    hasCriticalPolicy = true;
    policyReason = policyVerdict || rawPolicy || "High-risk policy liabilities identified in terms of service.";
  } else if (riskLevel === "MEDIUM" && (
    /forced arbitration|arbitration waiver|class action waiver|sell.*personal data|biometric|indefinite retention/i.test(policyVerdict + " " + rawPolicy)
  )) {
    hasCriticalPolicy = true;
    policyReason = policyVerdict || "Critical arbitration or data liability found in terms.";
  }

  // Check v2 analysis findings if present
  if (data.analysis && Array.isArray(data.analysis.findings)) {
    const criticalFindings = data.analysis.findings.filter(f =>
      f && (f.potential_concern_level === "high" || f.potential_concern_level === "critical")
    );
    if (criticalFindings.length > 0) {
      hasCriticalPolicy = true;
      if (!policyReason) {
        policyReason = criticalFindings.map(f => f.explanation || f.category).filter(Boolean).slice(0, 2).join("; ");
      }
    }
  }

  // 2. Exposure / Breach Evaluation
  if (data.breach_found === true) {
    hasCriticalBreach = true;
    const count = data.breach_count || 1;
    const tags = data.breach_tags ? ` (${data.breach_tags})` : "";
    breachReason = `Active public breach records found in verified database: ${count} incident(s)${tags}.`;
  } else if (data.breach && data.breach.evidence && data.breach.evidence.found === true) {
    hasCriticalBreach = true;
    const names = Array.isArray(data.breach.evidence.names) ? data.breach.evidence.names.slice(0, 3).join(", ") : "";
    breachReason = `Public breach records confirmed in database${names ? `: ${names}` : ""}.`;
  }

  // Check Personal Exposure response format (from Exposure Vault audit)
  if (data.overall_risk === "HIGH" || data.overall_risk === "CRITICAL" || (Number.isInteger(data.total_breaches) && data.total_breaches > 0)) {
    hasCriticalBreach = true;
    breachReason = data.verdict || `${data.total_breaches || 1} personal breach incident(s) with exposed credentials.`;
  }

  // 3. Canary detection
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
      platformName: data.platform_name || extractPlatformName(data.requested_url || data.url || ""),
      targetUrl: data.requested_url || data.url || "",
      policyUrl: data.policy_url || ""
    };
  }
  return null;
}

async function notifyTabWithStarlightAlert(targetTabId, threats) {
  if (!threats) return;

  const deliverToTab = async (id) => {
    try {
      await chrome.tabs.sendMessage(id, {
        type: "PROTEX_SHOW_STARLIGHT_NOTIFICATION",
        payload: threats
      });
      return true;
    } catch {
      try {
        await chrome.scripting.executeScript({
          target: { tabId: id },
          files: ["content-notifier.js"]
        });
        await chrome.tabs.sendMessage(id, {
          type: "PROTEX_SHOW_STARLIGHT_NOTIFICATION",
          payload: threats
        });
        return true;
      } catch {
        return false;
      }
    }
  };

  // 1. Deliver to targetTabId
  if (Number.isInteger(targetTabId) && targetTabId >= 0) {
    await deliverToTab(targetTabId);
  }

  // 2. Also deliver to current active tab in focused window
  try {
    const [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
    if (activeTab && activeTab.id && activeTab.id !== targetTabId && validTarget(activeTab.url)) {
      await deliverToTab(activeTab.id);
    }
  } catch {}
}

async function handleBackgroundAgentScan(tabId, url, windowId) {
  if (scansLocked || !validTarget(url)) return;

  const domain = extractDomain(url);
  if (!domain) return;

  try {
    const stored = await chrome.storage.local.get([AGENT_MODE_STORAGE_KEY, AGENT_MODE_DAILY_KEY]);
    if (!stored || stored[AGENT_MODE_STORAGE_KEY] !== true) return;

    const today = getTodayDateString();
    const dailyMap = stored[AGENT_MODE_DAILY_KEY] || {};
    const todayList = Array.isArray(dailyMap[today]) ? dailyMap[today] : [];
    if (todayList.includes(domain)) return;

    if (bgAgentDebounceTimers.has(tabId)) {
      clearTimeout(bgAgentDebounceTimers.get(tabId));
      bgAgentDebounceTimers.delete(tabId);
    }

    const timer = setTimeout(async () => {
      bgAgentDebounceTimers.delete(tabId);
      if (scansLocked) return;

      try {
        const currentTab = await chrome.tabs.get(tabId);
        if (!currentTab || currentTab.url !== url) return;
      } catch {
        return;
      }

      const freshStored = await chrome.storage.local.get([AGENT_MODE_STORAGE_KEY, AGENT_MODE_DAILY_KEY]);
      if (!freshStored || freshStored[AGENT_MODE_STORAGE_KEY] !== true) return;
      const freshTodayList = Array.isArray(freshStored[AGENT_MODE_DAILY_KEY]?.[today]) ? freshStored[AGENT_MODE_DAILY_KEY][today] : [];
      if (freshTodayList.includes(domain)) return;

      let state = stateFor(tabId);
      const snapshot = Object.freeze({
        requestId: crypto.randomUUID(),
        tabId: tabId,
        requestedUrl: url,
        navigationGeneration: state.navigationGeneration
      });
      state.requestIds.add(snapshot.requestId);
      state.latest = snapshot;

      try {
        const response = await fetch("http://localhost:8000/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: snapshot.requestedUrl, trigger: "agent_mode" })
        });

        if (!response.ok) return;
        const data = await response.json();

        if (data && data.kill_switch_triggered) {
          await onMonitorBackendKill(data);
          return;
        }

        tabScanStore.set(tabId, { snapshot, data });

        if (!freshTodayList.includes(domain)) {
          freshTodayList.push(domain);
        }
        await chrome.storage.local.set({
          [AGENT_MODE_DAILY_KEY]: { [today]: freshTodayList }
        });

        broadcast({ type: "SCAN_REGISTERED", snapshot, windowId });
        broadcast({ type: "SAVE_SCAN_RESULT", snapshot, data });

        const threats = detectCriticalThreats(data);
        if (threats) {
          await notifyTabWithStarlightAlert(tabId, threats);
        }
      } catch (scanErr) {
        console.debug("Autonomous background agent scan failed:", scanErr);
      }
    }, 1200);

    bgAgentDebounceTimers.set(tabId, timer);
  } catch (err) {
    console.debug("handleBackgroundAgentScan error:", err);
  }
}

// ==========================================================================
// Autonomous Hourly Personal Data Exposure Radar (MV3 Background)
// Automatically audits dark web, OSINT, and identity exposure every 60 minutes
// when Agent Mode is ON and a vault profile is configured.
// Rotates through distinct hourly focus vectors with 100% real live data.
// ==========================================================================

const HOURLY_EXPOSURE_ALARM = "protex_hourly_exposure_scan";
const EXPOSURE_STORAGE_KEY = "protex_exposure_vault_v1";
const EXPOSURE_KEY_JWK_STORAGE = "protex_vault_key_jwk_v1";
const EXPOSURE_CYCLE_STORAGE_KEY = "protex_exposure_hour_cycle";
const EXPOSURE_LAST_RESULTS_KEY = "protex_latest_exposure_results";
const EXPOSURE_LAST_RUN_TIMESTAMP_KEY = "protex_exposure_last_run_timestamp";

let isHourlyExposureRunning = false;

async function getDecryptedVaultProfile() {
  try {
    const stored = await chrome.storage.local.get([EXPOSURE_STORAGE_KEY, EXPOSURE_KEY_JWK_STORAGE]);
    const bundle = stored && stored[EXPOSURE_STORAGE_KEY];
    const jwk = stored && stored[EXPOSURE_KEY_JWK_STORAGE];
    if (!bundle || !jwk || !Array.isArray(bundle.iv) || !Array.isArray(bundle.data)) {
      return null;
    }
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "AES-GCM" },
      false,
      ["decrypt"]
    );
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: new Uint8Array(bundle.iv) },
      key,
      new Uint8Array(bundle.data)
    );
    return JSON.parse(new TextDecoder().decode(decrypted));
  } catch (err) {
    console.debug("Failed to decrypt vault in background worker:", err);
    return null;
  }
}

async function triggerHourlyExposureScan(forcedCycle = null) {
  if (isHourlyExposureRunning || scansLocked) return null;
  isHourlyExposureRunning = true;

  try {
    const stored = await chrome.storage.local.get([
      AGENT_MODE_STORAGE_KEY,
      EXPOSURE_CYCLE_STORAGE_KEY,
      EXPOSURE_LAST_RUN_TIMESTAMP_KEY
    ]);

    if (stored[AGENT_MODE_STORAGE_KEY] !== true) {
      console.debug("Agent mode not enabled; skipping hourly exposure scan.");
      return null;
    }

    const profile = await getDecryptedVaultProfile();
    if (!profile || (!profile.email && !profile.username && !profile.name && !profile.card)) {
      console.debug("Vault profile unconfigured or empty; skipping hourly exposure scan.");
      return null;
    }

    let hourCycle = Number.isInteger(forcedCycle) && forcedCycle >= 0
      ? forcedCycle
      : (Number.isInteger(stored[EXPOSURE_CYCLE_STORAGE_KEY]) ? stored[EXPOSURE_CYCLE_STORAGE_KEY] : 0);

    let cardBin = "";
    let cardLast4 = "";
    if (profile.card) {
      const rawDigits = profile.card.replace(/\D/g, "");
      if (rawDigits.length >= 6) cardBin = rawDigits.slice(0, 6);
      if (rawDigits.length >= 4) cardLast4 = rawDigits.slice(-4);
    }

    let imageHash = "";
    if (profile.image) {
      try {
        const imgBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(profile.image));
        imageHash = Array.from(new Uint8Array(imgBuf)).map((b) => b.toString(16).padStart(2, "0")).join("");
      } catch {}
    }

    broadcast({ type: "EXPOSURE_SCAN_STARTED", hour_cycle: hourCycle });

    const response = await fetch("http://localhost:8000/v2/exposure/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: profile.name || "",
        dob: profile.dob || "",
        email: profile.email || "",
        username: profile.username || "",
        phone: profile.phone || "",
        card_bin: cardBin,
        card_last4: cardLast4,
        image_hash: imageHash,
        hour_cycle: hourCycle
      })
    });

    if (!response.ok) {
      console.debug("Hourly exposure scan endpoint returned error:", response.status);
      broadcast({ type: "EXPOSURE_SCAN_FAILED", error: `HTTP ${response.status}`, hour_cycle: hourCycle });
      return null;
    }

    const data = await response.json();
    const nextCycle = hourCycle + 1;
    const now = Date.now();

    await chrome.storage.local.set({
      [EXPOSURE_LAST_RESULTS_KEY]: data,
      [EXPOSURE_CYCLE_STORAGE_KEY]: nextCycle,
      [EXPOSURE_LAST_RUN_TIMESTAMP_KEY]: now
    });

    broadcast({
      type: "EXPOSURE_RESULTS_UPDATED",
      data,
      hour_cycle: hourCycle,
      next_cycle: nextCycle,
      timestamp: now
    });

    if (data.overall_risk === "HIGH" || data.overall_risk === "CRITICAL" || (Number.isInteger(data.total_breaches) && data.total_breaches > 0)) {
      try {
        const [activeTab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
        if (activeTab && activeTab.id) {
          await notifyTabWithStarlightAlert(activeTab.id, {
            hasCriticalPolicy: false,
            hasCriticalBreach: true,
            breachReason: data.verdict || `Autonomous Radar: ${data.total_breaches || 1} breach incident(s) detected during hourly cycle.`,
            hasCanary: false,
            riskLevel: data.overall_risk || "HIGH",
            platformName: "Hourly Identity Radar",
            targetUrl: activeTab.url || "",
            policyUrl: ""
          });
        }
      } catch (alertErr) {
        console.debug("Could not deliver Starlight notification for hourly exposure:", alertErr);
      }
    }

    return data;
  } catch (err) {
    console.debug("Hourly exposure scan encountered exception:", err);
    broadcast({ type: "EXPOSURE_SCAN_FAILED", error: err.message || String(err) });
    return null;
  } finally {
    isHourlyExposureRunning = false;
  }
}

async function syncHourlyExposureAlarm(immediateIfDue = false) {
  try {
    const stored = await chrome.storage.local.get([
      AGENT_MODE_STORAGE_KEY,
      EXPOSURE_STORAGE_KEY,
      EXPOSURE_LAST_RUN_TIMESTAMP_KEY
    ]);

    const isAgentMode = stored[AGENT_MODE_STORAGE_KEY] === true;
    const hasVault = Boolean(stored[EXPOSURE_STORAGE_KEY]);

    if (isAgentMode && hasVault) {
      const existing = await chrome.alarms.get(HOURLY_EXPOSURE_ALARM);
      if (!existing) {
        chrome.alarms.create(HOURLY_EXPOSURE_ALARM, {
          periodInMinutes: 60,
          delayInMinutes: 60
        });
        console.debug("Created periodic hourly exposure alarm (60m).");
      }

      if (immediateIfDue) {
        const lastRun = stored[EXPOSURE_LAST_RUN_TIMESTAMP_KEY] || 0;
        const oneHourMs = 60 * 60 * 1000;
        if (!lastRun || (Date.now() - lastRun) >= oneHourMs) {
          triggerHourlyExposureScan();
        }
      }
    } else {
      await chrome.alarms.clear(HOURLY_EXPOSURE_ALARM);
      console.debug("Cleared hourly exposure alarm (Agent mode off or vault unconfigured).");
    }
  } catch (err) {
    console.debug("Error syncing hourly exposure alarm:", err);
  }
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm && alarm.name === HOURLY_EXPOSURE_ALARM) {
    triggerHourlyExposureScan();
  }
});

// Sync on worker initialization
syncHourlyExposureAlarm(false);

globalThis.ProtexMonitorControl = Object.freeze({ onBackendKill: onMonitorBackendKill });
importScripts("monitor-worker.js");
