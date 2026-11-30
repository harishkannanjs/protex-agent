// Independent MV3 monitoring. Never reads or writes the manual scanner's results.
(() => {
  "use strict";

  const ROOT = "http://localhost:8000/v2/monitor";
  const KEY = "protexMonitorPreferences";
  const LOCK = "protexControlLock";
  const TICK = "protex-monitor-reconcile";
  const DRAIN = "protex-monitor-intents";
  const TERMINAL_FAILURE = new Set(["failed", "cancelled", "interrupted"]);
  const STATES = new Set(["queued", "running", "completed", ...TERMINAL_FAILURE]);
  const inFlight = new Map();
  const controllers = new Set();
  let serial = Promise.resolve();
  let revision = 0;
  let cached = null;
  let checkedAt = null;
  let lastError = null;
  let lastKill = null;

  class MonitorError extends Error {
    constructor(reason, message, retryable = false) {
      super(message);
      this.reason = reason;
      this.retryable = retryable;
    }
  }

  const unavailable = (reason, message, retryable = false) => new MonitorError(reason, message, retryable);
  const text = (value, length = 500) => typeof value === "string" ? value.slice(0, length) : "";
  function report(error) {
    lastError = {
      reason: error instanceof MonitorError ? error.reason : "unavailable",
      message: error instanceof MonitorError ? error.message : "Monitoring is unavailable. Try Refresh or reconnect the local service.",
      at: new Date().toISOString()
    };
    return lastError;
  }
  function hint() {
    chrome.runtime.sendMessage({ type: "PROTEX_MONITOR_UPDATED" }).catch(() => {});
  }
  function enqueue(operation) {
    const work = serial.then(() => ready).then(operation);
    serial = work.catch(() => {});
    return work;
  }
  function runEvent(operation) {
    enqueue(operation).catch(error => { report(error); hint(); });
  }

  function fallbackZone() {
    const offset = -new Date().getTimezoneOffset();
    return `UTC${offset >= 0 ? "+" : "-"}${String(Math.floor(Math.abs(offset) / 60)).padStart(2, "0")}:${String(Math.abs(offset) % 60).padStart(2, "0")}`;
  }
  function validateTimezone(value) {
    if (typeof value !== "string" || !value.trim() || value.length > 80) {
      throw unavailable("invalid_settings", "Enter an IANA timezone or UTC+HH:MM / UTC-HH:MM.");
    }
    const zone = value.trim();
    if (/^UTC[+-](?:0\d|1[0-3]):[0-5]\d$/.test(zone) || /^UTC[+-]14:00$/.test(zone)) return zone;
    try { new Intl.DateTimeFormat("en", { timeZone: zone }).format(); return zone; }
    catch { throw unavailable("invalid_settings", "The timezone is not supported. Try UTC+HH:MM or UTC-HH:MM."); }
  }
  function dayFor(zone) {
    const offset = /^UTC([+-])(\d{2}):(\d{2})$/.exec(zone);
    if (offset) {
      const minutes = (Number(offset[2]) * 60 + Number(offset[3])) * (offset[1] === "+" ? 1 : -1);
      return new Date(Date.now() + minutes * 60000).toISOString().slice(0, 10);
    }
    try {
      const parts = new Intl.DateTimeFormat("en", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit" }).formatToParts();
      const part = name => parts.find(item => item.type === name).value;
      return `${part("year")}-${part("month")}-${part("day")}`;
    } catch { return new Date().toISOString().slice(0, 10); }
  }

  function publicHostname(input) {
    const host = input.toLowerCase().replace(/\.+$/, "");
    if (!host || host.length > 253) return null;
    if (host.startsWith("[")) {
      // Only ordinary global unicast IPv6; reject transition, special-use and documentation ranges.
      if (!host.endsWith("]") || host.includes("%") || host.includes(".")) return null;
      const words = host.slice(1, -1).split(":");
      const first = parseInt(words[0], 16);
      const second = parseInt(words[1] || "0", 16);
      if (!(first >= 0x2000 && first <= 0x3fff) || first === 0x2002 ||
          (first === 0x2001 && (second <= 0x1ff || second === 0xdb8)) ||
          (first === 0x3fff && second < 0x1000)) return null;
      return host;
    }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
      const [a, b, c, d] = host.split(".").map(Number);
      if ([a, b, c, d].some(n => n > 255) || a === 0 || a === 10 || a === 127 || a >= 224 ||
          (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b <= 31) ||
          (a === 192 && ((b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99) || b === 168)) ||
          (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
          (a === 203 && b === 0 && c === 113)) return null;
      return host;
    }
    if (!host.includes(".") || /(?:^|\.)(?:localhost|local|internal|test|invalid|example|onion|arpa)$/.test(host)) return null;
    if (!host.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
    return host;
  }
  function normalizeOrigin(value) {
    if (typeof value !== "string" || value.length > 16384) return null;
    try {
      const parsed = new URL(value);
      if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password ||
          (parsed.port && !["80", "443"].includes(parsed.port))) return null;
      const host = publicHostname(parsed.hostname);
      if (!host || host.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return null;
      const defaultPort = parsed.protocol === "https:" ? "443" : "80";
      const port = parsed.port && parsed.port !== defaultPort ? `:${parsed.port}` : "";
      return { site: host, url: `${parsed.protocol}//${host}${port}` };
    } catch { return null; }
  }
  function exclusion(value) {
    if (typeof value !== "string" || value.length > 2048 || /[\s@?#\\]/.test(value)) return null;
    const candidate = value.includes("://") ? value : `https://${value}`;
    try {
      const parsed = new URL(candidate);
      if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) return null;
      if (parsed.port && !((parsed.protocol === "http:" && parsed.port === "80") || (parsed.protocol === "https:" && parsed.port === "443"))) return null;
      const host = publicHostname(parsed.hostname);
      if (!host || host.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(host)) return null;
      const port = parsed.port && !((parsed.protocol === "http:" && parsed.port === "80") || (parsed.protocol === "https:" && parsed.port === "443")) ? `:${parsed.port}` : "";
      return `${parsed.protocol}//${host}${port}`;
    } catch { return null; }
  }
  function validateSettings(value) {
    if (!value || typeof value !== "object" || typeof value.passive_enabled !== "boolean" ||
        typeof value.scheduled_enabled !== "boolean" || !Array.isArray(value.excluded_sites) || value.excluded_sites.length > 100) {
      throw unavailable("invalid_settings", "Supply both monitoring choices, a timezone, and at most 100 excluded public hostnames.");
    }
    const hosts = value.excluded_sites.map(exclusion);
    if (hosts.some(host => !host)) throw unavailable("invalid_settings", "Excluded sites must be exact public hostnames or HTTP(S) origins on ports 80/443, without paths, credentials or other ports.");
    return {
      passive_enabled: value.passive_enabled,
      scheduled_enabled: value.scheduled_enabled,
      timezone: validateTimezone(value.timezone),
      excluded_sites: [...new Set(hosts)]
    };
  }
  function preferences(raw) {
    const source = raw && typeof raw === "object" ? raw : {};
    let timezone;
    try { timezone = validateTimezone(source.timezone || fallbackZone()); }
    catch { timezone = "UTC"; }
    const date = dayFor(timezone);
    const keys = source.daily?.date === date && Array.isArray(source.daily.keys) ?
      [...new Set(source.daily.keys.filter(key => typeof key === "string" && publicHostname(key)))].slice(-100) : [];
    const submitted = Array.isArray(source.submitted) ? source.submitted.filter(item => item &&
      item.date === date && keys.includes(item.site) && validJobId(item.job_id) && STATES.has(item.state)).slice(-100) : [];
    const pending = Array.isArray(source.pending) ? source.pending.filter(item => item &&
      ["visit", "signup_hint"].includes(item.trigger) && normalizeOrigin(item.url)?.url === item.url &&
      Number.isFinite(Date.parse(item.created_at)) && Date.now() - Date.parse(item.created_at) < 86400000 &&
      Number(item.attempts || 0) < 3).slice(-20).map(item => ({
        url: item.url, trigger: item.trigger, created_at: item.created_at,
        attempts: Math.max(0, Number(item.attempts) || 0), retry_at: Math.max(0, Number(item.retry_at) || 0)
      })) : [];
    return {
      token: typeof source.token === "string" && /^[\x21-\x7e]{32,512}$/.test(source.token) ? source.token : "",
      passive_enabled: source.passive_enabled === true,
      scheduled_enabled: source.scheduled_enabled === true,
      timezone,
      excluded_sites: Array.isArray(source.excluded_sites) ? [...new Set(source.excluded_sites.map(exclusion).filter(Boolean))].slice(0, 100) : [],
      daily: { date, keys }, pending, submitted
    };
  }
  async function load() {
    const stored = await chrome.storage.local.get([KEY, LOCK]);
    const record = stored[LOCK];
    // Match the manual controller: an absent first-install record is unlocked;
    // only an explicit stored lock or corrupt/unavailable state stays locked.
    let locked = record !== undefined && (record === null || typeof record !== "object" || record.locked !== false);
    const control = globalThis.ProtexMonitorControl;
    if (typeof control?.isLocked === "function") {
      try { if ((await control.isLocked()) !== false) locked = true; }
      catch { locked = true; }
    }
    const prefs = preferences(stored[KEY]);
    if (locked && prefs.pending.length) {
      prefs.pending = [];
      await save(prefs);
    }
    return { prefs, locked };
  }
  const save = prefs => chrome.storage.local.set({ [KEY]: prefs });
  function cancelRequests() {
    revision += 1;
    controllers.forEach(controller => controller.abort());
    inFlight.clear();
  }
  function invalidateControl() {
    cancelRequests();
    return enqueue(async () => {
      const { prefs } = await load();
      prefs.pending = [];
      await save(prefs);
      hint();
    }).catch(error => { report(error); hint(); });
  }
  globalThis.ProtexMonitor = Object.freeze({ invalidateControl });

  async function request(path, prefs, method = "GET", body) {
    const controller = new AbortController();
    const epoch = revision;
    controllers.add(controller);
    const timeout = setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(`${ROOT}${path}`, {
        method, signal: controller.signal, credentials: "omit", cache: "no-store", redirect: "error",
        headers: { ...(prefs.token ? { Authorization: `Bearer ${prefs.token}` } : {}), ...(body ? { "Content-Type": "application/json" } : {}) },
        ...(body ? { body: JSON.stringify(body) } : {})
      });
      if (epoch !== revision) throw unavailable("control_changed", "Monitoring work was stopped because control changed.");
      if (!response.ok) {
        let code = "";
        try {
          const body = await response.json();
          code = typeof body?.detail?.code === "string" ? body.detail.code : "";
        } catch { /* A non-JSON error body is still a bounded rejection. */ }
        if (response.status === 401 || (response.status === 403 && (code === "ORIGIN_DENIED" || !code))) {
          cached = null;
          // Lost pairing cannot authenticate automatic work. Stop local consent
          // churn; the user must reconnect with the new service token.
          prefs.passive_enabled = false;
          prefs.scheduled_enabled = false;
          prefs.daily.keys = [];
          prefs.submitted = [];
          prefs.pending = [];
          await save(prefs);
          throw unavailable("authentication_required", "Pairing was rejected. Check PROTEX_MONITOR_TOKEN in the local service and reconnect.");
        }
        if (code === "PASSIVE_CONSENT_REQUIRED" || code === "AUTOMATION_PAUSED") {
          throw unavailable("paused", "The local service has not authorized this automatic check. Review and save monitoring choices to resume.");
        }
        if (code === "SITE_EXCLUDED") throw unavailable("excluded_site", "This site is excluded by the saved service settings.");
        if (code === "SITE_QUARANTINED") throw unavailable("quarantined", "This site is quarantined after a control event. Review and save monitoring choices before retrying.");
        if (code === "KILL_SWITCH_ACTIVE") throw unavailable("backend_halted", "The local service emergency stop is active. Monitoring cannot reset it.");
        const reason = response.status === 404 ? "not_found"
          : response.status === 429 ? (code === "QUEUE_CAPACITY" ? "queue_full" : "budget_limited")
          : code === "SETUP_REQUIRED" ? "setup_required"
          : response.status >= 500 ? "service_unavailable" : "service_rejected";
        throw unavailable(reason, `The local monitoring service rejected the request (HTTP ${response.status}${code ? `, ${code}` : ""}).`, response.status >= 500 && code !== "SETUP_REQUIRED");
      }
      const data = await response.json();
      if (epoch !== revision) throw unavailable("control_changed", "Monitoring work was stopped because control changed.");
      if (!data || typeof data !== "object" || Array.isArray(data)) throw unavailable("invalid_response", "The local service returned an invalid monitoring response.");
      return data;
    } catch (error) {
      if (error instanceof MonitorError) throw error;
      if (epoch !== revision) throw unavailable("control_changed", "Monitoring work was stopped because control changed.");
      throw unavailable("service_unavailable", "The local monitoring service is unreachable, timed out, or returned an unreadable response.", true);
    } finally {
      clearTimeout(timeout);
      controllers.delete(controller);
    }
  }
  function validJobId(value) { return typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value); }
  function coverageText(value) {
    if (typeof value === "string") return text(value, 1500);
    if (!value || typeof value !== "object") return "Policy coverage is partial; this is not a safety verdict.";
    const declared = Array.isArray(value.declared_document_ids) ? value.declared_document_ids.length : 0;
    const processed = Number(value.processed_excerpts) || 0;
    const reasons = Array.isArray(value.stop_reasons)
      ? value.stop_reasons.filter(item => typeof item === "string").slice(0, 3).join(" ") : "";
    return text(`Declared documents: ${declared}; processed excerpts: ${processed}. ${reasons || "Coverage is partial; this is not a safety verdict."}`, 1500);
  }
  function jobView(job) {
    if (!job || !validJobId(job.job_id) || !STATES.has(job.state)) return null;
    const policy = job.policy_change;
    return {
      job_id: job.job_id, site: text(job.site, 253), url: normalizeOrigin(job.url)?.url || "",
      activity_date: text(job.activity_date, 10), timezone: text(job.timezone, 80),
      trigger: text(job.trigger, 40), state: job.state, attempts: Number(job.attempts) || 0,
      created_at: text(job.created_at, 80), updated_at: text(job.updated_at, 80), error_code: text(job.error_code, 120),
      summary: typeof job.summary === "string" ? text(job.summary, 3000) : "",
      coverage: coverageText(job.coverage),
      policy_change: policy && typeof policy === "object" ? {
        state: text(policy.state, 60), previous_hash: text(policy.previous_hash, 128), current_hash: text(policy.current_hash, 128),
        previous_checked_at: text(policy.previous_checked_at, 80), checked_at: text(policy.checked_at, 80),
        source_url: text(policy.source_url, 2000), added_excerpt: text(policy.added_excerpt, 4000),
        removed_excerpt: text(policy.removed_excerpt, 4000),
        limitations: Array.isArray(policy.limitations) ? policy.limitations.map(item => text(item, 500)).filter(Boolean).slice(0, 10).join("; ") : text(policy.limitations, 1500)
      } : null
    };
  }
  function statusView(data, paired) {
    if (!paired) return { available: false, reason: text(data.reason, 100) || "setup_required" };
    if (typeof data.available !== "boolean") throw unavailable("invalid_response", "The local service did not return monitoring availability.");
    const capability = name => ({ available: data.capabilities?.[name]?.available === true, reason: text(data.capabilities?.[name]?.reason, 500) || "Not available from this service." });
    return {
      available: data.available, reason: text(data.reason, 200), settings: data.settings && {
        passive_enabled: data.settings.passive_enabled === true, scheduled_enabled: data.settings.scheduled_enabled === true,
        timezone: text(data.settings.timezone, 80), excluded_sites: Array.isArray(data.settings.excluded_sites) ? data.settings.excluded_sites.map(exclusion).filter(Boolean).slice(0, 100) : []
      },
      limits: { daily_jobs: Number(data.limits?.daily_jobs) || 20, daily_model_calls: Number(data.limits?.daily_model_calls) || 10, pending_jobs: Number(data.limits?.pending_jobs) || 20 },
      usage: { date: text(data.usage?.date, 10), jobs: Number(data.usage?.jobs) || 0, model_calls: Number(data.usage?.model_calls) || 0 },
      jobs: Array.isArray(data.jobs) ? data.jobs.map(jobView).filter(Boolean).slice(0, 100) : [],
      sites: Array.isArray(data.sites) ? data.sites.slice(0, 100).map(site => typeof site === "string" ? { site: text(site, 253) } : {
        site: text(site?.site, 253), url: normalizeOrigin(site?.url)?.url || "",
        quarantined: site?.quarantined === true, state: text(site?.latest_job?.state, 60),
        updated_at: text(site?.latest_job?.updated_at, 80)
      }) : [],
      kill_switch_active: data.kill_switch_active === true,
      kill_switch_generation: text(String(data.kill_switch_generation ?? ""), 100),
      automation_paused: data.automation_paused === true,
      capabilities: { personal_exposure: capability("personal_exposure"), email_followup: capability("email_followup") }
    };
  }
  async function handleBackendKill(status, prefs) {
    if (!status.kill_switch_active) { lastKill = null; return; }
    prefs.pending = [];
    await save(prefs);
    cancelRequests();
    if (lastKill !== status.kill_switch_generation) {
      lastKill = status.kill_switch_generation;
      const callback = globalThis.ProtexMonitorControl?.onBackendKill;
      if (typeof callback === "function") {
        try { await callback(status); }
        catch { throw unavailable("control_unavailable", "The service is halted, but the local control notification failed. Keep scanning stopped."); }
      }
    }
  }
  async function refresh(prefs, reconcile = true) {
    const data = await request("/status", prefs);
    cached = statusView(data, Boolean(prefs.token));
    checkedAt = new Date().toISOString();
    lastError = null;
    await handleBackendKill(cached, prefs);
    if (prefs.token && reconcile && !cached.kill_switch_active && cached.available) await reconcileDaily(prefs, cached.jobs);
    return cached;
  }
  function removeKey(prefs, site) {
    prefs.daily.keys = prefs.daily.keys.filter(key => key !== site);
    prefs.submitted = prefs.submitted.filter(item => item.site !== site);
  }
  function remember(prefs, job, site) {
    if (job.activity_date !== prefs.daily.date) return;
    removeKey(prefs, site);
    if (TERMINAL_FAILURE.has(job.state)) return;
    prefs.daily.keys = [...prefs.daily.keys, site].slice(-100);
    prefs.submitted = [...prefs.submitted, { site, job_id: job.job_id, date: job.activity_date, state: job.state }].slice(-100);
  }
  async function reconcileDaily(prefs, jobs = []) {
    const byId = new Map(jobs.map(job => [job.job_id, job]));
    for (const entry of [...prefs.submitted]) {
      let job = byId.get(entry.job_id);
      if (!job && entry.state !== "completed") {
        try {
          const data = await request(`/jobs/${encodeURIComponent(entry.job_id)}`, prefs);
          job = jobView(data.job);
          if (!job) throw unavailable("invalid_response", "A job could not be reconciled with the local service.");
        } catch (error) {
          if (error.reason === "not_found") { removeKey(prefs, entry.site); continue; }
          throw error;
        }
      }
      if (job) remember(prefs, job, entry.site);
    }
    // Legacy/orphan cache entries must never become permanent suppression keys.
    prefs.daily.keys = prefs.daily.keys.filter(site => prefs.submitted.some(item => item.site === site));
    await save(prefs);
  }
  function snapshot(prefs, locked, error = null) {
    const issue = error ? report(error) : lastError;
    const paired = Boolean(prefs.token);
    return {
      ok: !issue && cached?.available === true, available: !issue && cached?.available === true,
      reason: issue?.reason || cached?.reason || "setup_required", error: issue,
      connected: paired, control_locked: locked, checked_at: checkedAt, stale: Boolean(issue),
      status: paired ? cached : { available: false, reason: "setup_required" },
      preferences: paired ? {
        passive_enabled: prefs.passive_enabled, scheduled_enabled: prefs.scheduled_enabled,
        timezone: prefs.timezone, excluded_sites: prefs.excluded_sites
      } : null,
      local_pending: paired ? prefs.pending.length : 0
    };
  }
  async function workGate(prefs, needsPassive = false) {
    const current = await load();
    if (current.locked) throw unavailable("control_locked", "The local emergency stop is active. Re-arm using the existing system controls.");
    if (!prefs.token || current.prefs.token !== prefs.token) throw unavailable("setup_required", "Connect the local monitoring service first.");
    if (needsPassive && !current.prefs.passive_enabled) throw unavailable("paused", "Passive monitoring is paused locally.");
    if (!cached || !checkedAt || Date.now() - Date.parse(checkedAt) > 15000 || lastError) await refresh(prefs);
    if (!cached.available) throw unavailable(cached.reason || "unavailable", "Monitoring is unavailable. Check the local service setup.");
    if (cached.kill_switch_active) throw unavailable("backend_halted", "The local service emergency stop is active. Monitoring cannot reset it.");
    if (needsPassive && cached.automation_paused) throw unavailable("paused", "Automatic monitoring is paused after a control event. Review and save monitoring choices to resume.");
    const again = await load();
    if (again.locked || again.prefs.token !== prefs.token || (needsPassive && !again.prefs.passive_enabled)) {
      throw unavailable("control_changed", "Monitoring consent or control changed; this work was stopped.");
    }
  }
  async function submit(prefs, origin, trigger, force, passive) {
    if (prefs.excluded_sites.includes(origin.url)) throw unavailable("excluded_site", "This exact site is excluded from monitoring.");
    if (!force && prefs.daily.keys.includes(origin.site)) return { reused: true, local_cached: true };
    const key = `${prefs.daily.date}|${origin.site}`;
    if (inFlight.has(key)) return inFlight.get(key);
    const task = (async () => {
      await workGate(prefs, passive);
      const data = await request("/jobs", prefs, "POST", { url: origin.url, trigger, force, context: {} });
      const job = jobView(data.job);
      if (!job) throw unavailable("invalid_response", "The service did not acknowledge a monitoring job.");
      const { locked } = await load();
      if (locked) throw unavailable("control_locked", "The job was submitted before the local stop; refresh history to inspect its backend state.");
      remember(prefs, job, origin.site);
      await save(prefs);
      return { job, reused: data.reused === true, local_cached: false };
    })();
    inFlight.set(key, task);
    try { return await task; }
    finally { if (inFlight.get(key) === task) inFlight.delete(key); }
  }

  async function ensureAlarms() {
    if (!await chrome.alarms.get(TICK)) await chrome.alarms.create(TICK, { periodInMinutes: 1 });
  }
  async function scheduleDrain() {
    if (!await chrome.alarms.get(DRAIN)) await chrome.alarms.create(DRAIN, { delayInMinutes: 0.5 });
  }
  async function visibleOrigin(tabId) {
    const tab = await chrome.tabs.get(tabId);
    if (!tab.active || tab.incognito || tab.status !== "complete") return null;
    const win = await chrome.windows.get(tab.windowId);
    if (!win.focused || win.type !== "normal" || win.incognito) return null;
    const origin = normalizeOrigin(tab.url);
    if (!origin) return null;
    const again = await chrome.tabs.get(tabId);
    if (!again.active || again.incognito || again.status !== "complete" || again.url !== tab.url || again.windowId !== tab.windowId) return null;
    const trigger = /(?:^|\/)(?:signup|register|join|create-account)(?:\/|$)/i.test(new URL(tab.url).pathname) ? "signup_hint" : "visit";
    return { ...origin, trigger };
  }
  async function observe(tabId) {
    const { prefs, locked } = await load();
    if (locked || !prefs.token || !prefs.passive_enabled || cached?.kill_switch_active) return;
    let origin;
    try { origin = await visibleOrigin(tabId); } catch { return; } // Tab closure is not a service failure.
    if (!origin || prefs.excluded_sites.includes(origin.url) || prefs.daily.keys.includes(origin.site)) return;
    if (prefs.pending.some(item => normalizeOrigin(item.url)?.site === origin.site)) return;
    if (prefs.pending.length >= 20) throw unavailable("pending_limit", "The local monitoring queue is full (20 sites). Wait or pause monitoring.");
    prefs.pending.push({ url: origin.url, trigger: origin.trigger, created_at: new Date().toISOString(), attempts: 0, retry_at: 0 });
    const current = await load();
    if (current.locked || !current.prefs.passive_enabled) return;
    await save(prefs);
    await scheduleDrain();
    hint();
  }
  async function drain(prefs) {
    for (const intent of [...prefs.pending]) {
      const state = await load();
      if (state.locked || !state.prefs.passive_enabled || cached?.kill_switch_active) {
        prefs.pending = [];
        await save(prefs);
        return;
      }
      if (intent.retry_at > Date.now()) continue;
      const origin = normalizeOrigin(intent.url);
      if (!origin || prefs.excluded_sites.includes(origin.url) || prefs.daily.keys.includes(origin.site)) {
        prefs.pending = prefs.pending.filter(item => item !== intent);
        await save(prefs);
        continue;
      }
      // Persist the attempt before sending: suspension cannot cause a hot retry loop.
      intent.attempts += 1;
      intent.retry_at = Date.now() + (intent.attempts === 1 ? 60000 : 300000);
      await save(prefs);
      try {
        await submit(prefs, origin, intent.trigger, false, true);
        prefs.pending = prefs.pending.filter(item => item !== intent);
        lastError = null;
      } catch (error) {
        report(error);
        if (!error.retryable || intent.attempts >= 3) prefs.pending = prefs.pending.filter(item => item !== intent);
        await save(prefs);
        // A service outage gets one request per alarm, not one per pending site.
        if (error.retryable || ["authentication_required", "control_changed", "control_locked", "backend_halted"].includes(error.reason)) break;
      }
      await save(prefs);
    }
    hint();
  }

  async function dispatch(message) {
    let { prefs, locked } = await load();
    try {
      switch (message.type) {
        case "MONITOR_STATUS":
          await refresh(prefs);
          break;
        case "MONITOR_CONNECT": {
          if (typeof message.token !== "string" || !/^[\x21-\x7e]{32,512}$/.test(message.token)) {
            throw unavailable("invalid_token", "Use a valid pairing token (32–512 non-space characters).");
          }
          cancelRequests();
          cached = null;
          checkedAt = null;

          // Automatically sync the token to the local service backend
          try {
            const setupRes = await fetch(`${ROOT}/setup`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ token: message.token })
            });
            if (!setupRes.ok) {
              if (setupRes.status === 403) {
                throw unavailable("origin_denied", "Local service denied extension origin. Check PROTEX_EXTENSION_ID if set.");
              }
            }
          } catch (err) {
            if (err instanceof MonitorError) throw err;
            throw unavailable("service_unavailable", "Could not reach local service at http://localhost:8000. Is the backend running?");
          }

          // Pairing never restores or enables previous consent, even for the same token.
          prefs = { ...prefs, token: message.token, passive_enabled: false, scheduled_enabled: false,
            daily: { date: dayFor(prefs.timezone), keys: [] }, pending: [], submitted: [] };
          await save(prefs);
          await refresh(prefs, false);
          break;
        }
        case "MONITOR_SETTINGS": {
          const settings = validateSettings(message.settings);
          // A pause is committed BEFORE any network/gating operation, including offline failure.
          prefs.passive_enabled = false;
          prefs.scheduled_enabled = false;
          prefs.pending = [];
          await save(prefs);
          if (!prefs.token) throw unavailable("setup_required", "Connect the local monitoring service before saving settings.");
          if (settings.passive_enabled || settings.scheduled_enabled) await workGate(prefs);
          const epoch = revision;
          await request("/settings", prefs, "POST", settings);
          const control = await load();
          if (epoch !== revision || (control.locked && (settings.passive_enabled || settings.scheduled_enabled))) {
            // A local stop won the race after the enable request left. Revoke
            // the service authorization too; otherwise backend scheduling
            // could outlive the user's stop.
            if (control.locked && (settings.passive_enabled || settings.scheduled_enabled)) {
              try {
                await request("/settings", prefs, "POST", {
                  ...settings, passive_enabled: false, scheduled_enabled: false
                });
              } catch (error) {
                report(error);
                throw unavailable("control_changed", "Local control changed. The service may still hold the previous monitoring choices; reconnect and pause before continuing.");
              }
            }
            throw unavailable("control_changed", "Settings reached the service, but local monitoring remains paused because control changed.");
          }
          const zoneChanged = prefs.timezone !== settings.timezone;
          Object.assign(prefs, settings);
          if (zoneChanged) { prefs.daily = { date: dayFor(prefs.timezone), keys: [] }; prefs.submitted = []; }
          await save(prefs);
          cached = null;
          await refresh(prefs);
          break;
        }
        case "MONITOR_SCAN_CURRENT": {
          if (message.force !== true) throw unavailable("explicit_action_required", "A fresh current-site check requires an explicit force action.");
          await workGate(prefs);
          const win = await chrome.windows.getLastFocused({ windowTypes: ["normal"] });
          const [tab] = await chrome.tabs.query({ active: true, windowId: win.id });
          const origin = tab && await visibleOrigin(tab.id);
          if (!origin) throw unavailable("unsupported_site", "Select a complete, visible public HTTP(S) tab in a focused normal window. Incognito and private targets are excluded.");
          const result = await submit(prefs, origin, "manual", true, false);
          lastError = null;
          hint();
          return { ...snapshot(prefs, locked), ok: true, ...result };
        }
        case "MONITOR_CHECK_NOW": {
          await workGate(prefs);
          const data = await request("/check-now", prefs, "POST", {});
          // The endpoint's enqueue response is not a scan result or a freshness claim.
          lastError = null;
          hint();
          return { ...snapshot(prefs, locked), ok: true, accepted: true,
            jobs: Array.isArray(data.jobs) ? data.jobs.map(entry => {
              const view = jobView(entry?.job || entry);
              return view ? { ...view, reused: entry?.reused === true } : null;
            }).filter(Boolean).slice(0, 100) : [],
            skipped: Array.isArray(data.skipped) ? data.skipped.filter(item => item && typeof item === "object").map(item => ({
              site: text(item.site, 253), reason: text(item.reason, 80)
            })).slice(0, 100) : [],
            remaining_sites: Math.max(0, Number(data.remaining_sites) || 0) };
        }
        case "MONITOR_HISTORY": {
          if (!prefs.token) throw unavailable("setup_required", "Connect the local monitoring service to view history.");
          if (message.before != null && (typeof message.before !== "string" || message.before.length > 512)) throw unavailable("invalid_cursor", "The history cursor is invalid. Refresh history.");
          const path = `/jobs?${message.before ? `before=${encodeURIComponent(message.before)}&` : ""}limit=25`;
          const data = await request(path, prefs);
          if (!Array.isArray(data.jobs) || !(data.next_cursor == null || typeof data.next_cursor === "string" && data.next_cursor.length <= 512)) {
            throw unavailable("invalid_response", "The service returned an invalid history page.");
          }
          lastError = null;
          return { ...snapshot(prefs, locked), ok: true, jobs: data.jobs.map(jobView).filter(Boolean), next_cursor: data.next_cursor || null };
        }
        case "MONITOR_CANCEL": {
          if (!prefs.token || !validJobId(message.job_id)) throw unavailable("invalid_job", "Connect and select a valid monitoring job to cancel.");
          const data = await request(`/jobs/${encodeURIComponent(message.job_id)}/cancel`, prefs, "POST", {});
          const job = jobView(data.job);
          if (job) {
            const entry = prefs.submitted.find(item => item.job_id === job.job_id);
            if (entry) {
              remember(prefs, job, entry.site);
              await save(prefs);
            }
            if (cached) {
              cached.jobs = [job, ...(cached.jobs || []).filter(item => item.job_id !== job.job_id)].slice(0, 50);
            }
          }
          lastError = null;
          hint();
          return { ...snapshot(prefs, locked), ok: true, job };
        }
        default: throw unavailable("unsupported_message", "This monitoring action is not supported.");
      }
      ({ prefs, locked } = await load());
      hint();
      return snapshot(prefs, locked);
    } catch (error) {
      ({ prefs, locked } = await load());
      return { ...snapshot(prefs, locked, error), ok: false };
    }
  }

  const ready = (async () => {
    if (typeof chrome.storage.local.setAccessLevel === "function") {
      await chrome.storage.local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
    }
    const { prefs, locked } = await load();
    // Persist normalized/pruned intents and keys, but never infer consent from backend settings.
    await save(prefs);
    await ensureAlarms();
    if (!locked && prefs.passive_enabled && prefs.pending.length) await scheduleDrain();
  })();
  ready.catch(error => { report(error); hint(); });

  const TYPES = new Set(["MONITOR_STATUS", "MONITOR_CONNECT", "MONITOR_SETTINGS", "MONITOR_SCAN_CURRENT", "MONITOR_CHECK_NOW", "MONITOR_HISTORY", "MONITOR_CANCEL"]);
  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (sender.id !== chrome.runtime.id || sender.tab || !message || !TYPES.has(message.type)) return false;
    enqueue(() => dispatch(message)).then(respond, error => respond({ ok: false, available: false, reason: "unavailable", error: report(error) }));
    return true;
  });
  chrome.tabs.onUpdated.addListener((tabId, change) => {
    if (change.status === "complete" || typeof change.url === "string") runEvent(() => observe(tabId));
  });
  chrome.tabs.onActivated.addListener(info => runEvent(() => observe(info.tabId)));
  chrome.windows.onFocusChanged.addListener(windowId => {
    if (windowId < 0) return;
    runEvent(async () => {
      const { locked, prefs } = await load();
      if (locked || !prefs.passive_enabled) return;
      const [tab] = await chrome.tabs.query({ active: true, windowId });
      if (tab) await observe(tab.id);
    });
  });
  chrome.alarms.onAlarm.addListener(alarm => {
    if (![TICK, DRAIN].includes(alarm.name)) return;
    runEvent(async () => {
      const { prefs, locked } = await load();
      // Scheduled-only installations still need status/kill reconciliation and
      // daily-cache cleanup; only intent draining depends on passive consent.
      if (locked || !prefs.token) return;
      if (alarm.name === TICK) await refresh(prefs);
      if (prefs.passive_enabled) await drain(prefs);
    });
  });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (changes[LOCK]) {
      // Both stop and re-arm discard old intents; re-arm never replays pre-stop work.
      invalidateControl();
    } else if (changes[KEY] && changes[KEY].oldValue?.token !== changes[KEY].newValue?.token) {
      cancelRequests();
      cached = null;
      checkedAt = null;
    }
  });
})();
