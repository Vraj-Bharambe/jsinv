// background.js - MV3 service worker. The static-scanning half.
//
// Watches every request a tab makes (webRequest, observe-only), then fetches the
// JS/CSS/JSON bodies and runs the shared detection engine over them. On top of
// what the page executed, this reaches:
//   - sourcemaps, including blind .map probes when the comment was stripped
//   - service workers and asset manifests, which enumerate chunks the user never
//     triggered (admin-only routes, report builders, feature-flagged code)
//   - Next.js build manifests, resolved from the buildId
//   - unbundled /node_modules/<pkg>/ paths
//
// Combined with collector.js's runtime reads, that covers both halves: versions
// that only exist at runtime, and files the browser never executed.
//
// MV3 service workers are killed when idle, so per-tab state lives in
// api.storage.session and the vuln databases live in IndexedDB.

import {
  detect, detectPath, detectHtmlExtras, detectSourcemap, detectRuntime,
  consolidate, sourcemapUrl, extractRedirects, maxSeverity, severityLabel,
} from "./detect.js";
import { RetireDB, OsvDB, SnykDB, VulnStore } from "./vulndb.js";
import { readZipJson } from "./zip.js";
import { api } from "./platform.js";
import { pageScope } from "./scope.js";
import { DB_NAMES, parsePairing } from "./common.js";

const SKIP_EXT = /\.(png|jpe?g|gif|svg|ico|woff2?|ttf|eot|mp4|webm|pdf|zip|gz|avif|webp)(\?|$)/i;
const ASSET_EXT = /\.(m?js|cjs|css|json|map)(\?|$)/i;
const MANIFEST_PATHS = [
  "/asset-manifest.json", "/build-manifest.json", "/manifest.json",
  "/static/asset-manifest.json", "/static/js/manifest.json", "/assets/manifest.json",
  "/precache-manifest.js", "/sw.js", "/service-worker.js", "/serviceworker.js",
  "/mix-manifest.json", "/rev-manifest.json", "/webpack-assets.json",
  "/.vite/manifest.json", "/dist/.vite/manifest.json", "/build/manifest.json",
];
const MAX_BODY = 12 * 1024 * 1024;
// Parallel fetches for discovered assets. Chromium allows 6 per host anyway, so
// going higher only queues them in the network stack.
const FETCH_CONCURRENCY = 6;
// Per-tab ceiling on raw findings. Without one a long session on a heavy SPA
// grows the array, and the session-storage blob, without limit.
const MAX_FINDINGS = 50_000;
const RE_NEXT_BUILDID = /"buildId"\s*:\s*"([\w-]{1,60})"/;

// ------------------------------------------------------------------ state
// tabId -> { origin, findings[], seen:Set, assets[], runtime, redirects[], scanning }
const tabs = new Map();
let vulndb = new VulnStore();
let dbInfo = { labels: [], counts: {} };
const wrLog = [];
let settings = {
  autoScan: true, fetchMaps: true, probeManifests: true,
  minConfidence: "low", scanLimit: 4_000_000,
  sameOriginOnly: true, allowHosts: "",
  burpSync: false, burpPairing: "",
  autoDb: true,     // download retire.js + OSV on start when none is loaded
  scopeOnly: false, // "In-scope only": pages outside scope are not scanned or shown
  scopeHosts: "",   // used when Burp's scope is not synced: "acme.tld *.client.tld"
};

/**
 * The page's place in the engagement scope: Burp's Target > Scope when the sync
 * carries it, else the typed host list. inScope is null when no scope is set.
 */
function scopeOf(state) {
  const nav = state.navigations || [];
  const url = nav.length ? nav[nav.length - 1] : (state.origin ? state.origin + "/" : "");
  const burpScope = settings.burpSync ? burpState.scope : null;
  return { on: !!settings.scopeOnly, ...pageScope(url, { burpScope, hosts: settings.scopeHosts }) };
}

/** True when In-scope only is on and this page is known to be outside scope. */
const outOfScope = (state) => !!settings.scopeOnly && scopeOf(state).inScope === false;

/**
 * May the extension ORIGINATE a request to this URL?
 *
 * Only for URLs the extension discovered itself - manifest entries, blind .map
 * probes, client-side redirect targets, the collector's script list. Traffic the
 * browser already made is observed, not originated, and is always scanned.
 *
 * Without this the target decided where an authenticated scanner went: a page
 * carrying location="https://elsewhere.tld/x.js" made the extension fetch that
 * host with credentials, which on an engagement is a scope violation nobody
 * authorised. The CLI has had --allow-domain since the start; this is the same
 * rule, enforced in the same place.
 */
function inScope(url, state) {
  if (!settings.sameOriginOnly) return true;
  let u;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  if (!state.origin) return true;                 // origin not established yet
  if (u.origin === state.origin) return true;
  const host = u.hostname.toLowerCase();
  for (const raw of String(settings.allowHosts || "").split(/[\s,]+/)) {
    const s = raw.trim().toLowerCase().replace(/^\*\./, "");
    if (s && (host === s || host.endsWith("." + s))) return true;
  }
  return false;
}

/** Scan a URL the extension discovered itself. Scope-checked; see inScope(). */
async function analyzeDiscovered(tabId, url, depth = 0, hops = 0) {
  const state = tabState(tabId);
  if (!inScope(url, state)) {
    state.outOfScope = (state.outOfScope || 0) + 1;
    return;
  }
  // The check above sees only this URL, so fetch() must not follow a 3xx by
  // itself: analyzeUrl follows each hop through this function, checked again.
  await analyzeUrl(tabId, url, depth, settings.sameOriginOnly ? "manual" : "follow", hops);
}

// Where the extension's own 3xx responses point. A "manual" fetch hides the
// Location header, but webRequest still sees it (tabId -1).
const ownRedirects = new Map();
function noteOwnRedirect(from, to) {
  ownRedirects.set(from.split("#")[0], to);
  if (ownRedirects.size > 200) ownRedirects.delete(ownRedirects.keys().next().value);
}
async function ownRedirectTarget(url) {
  const key = url.split("#")[0];
  // The event can land just after fetch() resolves: wait for it briefly.
  for (let i = 0; i < 20 && !ownRedirects.has(key); i++) await new Promise((r) => setTimeout(r, 25));
  const to = ownRedirects.get(key);
  ownRedirects.delete(key);
  return to;
}
const MAX_HOPS = 10;

const MAX_ERRORS = 200;
function noteError(state, msg) {
  if (state.errors.length < MAX_ERRORS) state.errors.push(msg);
}

/** Run jobs with a small concurrency limit instead of strictly one at a time. */
async function inBatches(items, limit, fn) {
  const list = [...items];
  while (list.length) {
    await Promise.all(list.splice(0, limit).map((x) => fn(x)));
  }
}

/** Record a committed document, ignoring a repeat of the same URL. */
function noteNavigation(tabId, url) {
  const st = tabState(tabId);
  st.navigations = st.navigations || [];
  if (st.navigations[st.navigations.length - 1] !== url) {
    st.navigations.push(url);
    if (st.navigations.length > 25) st.navigations.shift();
  }
  return st;
}

/** Record a redirect hop. A hop to itself is meaningless and must never be stored. */
function noteRedirect(tabId, from, status, to) {
  if (!from || !to || from === to) return;
  const st = tabState(tabId);
  if (st.redirects.some((r) => r.from === from && r.to === to)) return;
  st.redirects.push({ from, status, to });
  if (st.redirects.length > 50) st.redirects.shift();
}

/** A fresh inventory; keep: what survives from the page before. */
const newTabState = (origin = null, keep = {}) => ({
  origin, findings: [], seen: new Set(), assets: [],
  runtime: null, redirects: [], scanning: 0, errors: [], ...keep,
});

function tabState(tabId) {
  let s = tabs.get(tabId);
  if (!s) {
    s = newTabState();
    tabs.set(tabId, s);
  }
  return s;
}

async function loadSettings() {
  try {
    const got = await api.storage.local.get("settings");
    if (got.settings) settings = { ...settings, ...got.settings };
  } catch { /* defaults stand */ }
}

// ------------------------------------------------------------------ vuln DBs
// IndexedDB, because OSV data can be far larger than storage.local comfortably holds.
const DB_NAME = "jsinv";
const DB_STORE = "vulndb";

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

// Firefox set to never remember history (permanent private browsing) refuses
// IndexedDB writes with InvalidStateError; storage.local still works and persists
// there, so the databases fall back to it.
const fallbackKey = (key) => "vulndb:" + key;

async function idbPut(key, value) {
  try {
    await idbPutRaw(key, value);
  } catch (e) {
    if (!e || e.name !== "InvalidStateError") throw e;
    await api.storage.local.set({ [fallbackKey(key)]: value });
  }
  return true;
}

async function idbGet(key) {
  let value;
  try { value = await idbGetRaw(key); } catch { /* IndexedDB unavailable here */ }
  if (value !== undefined) return value;
  return (await api.storage.local.get(fallbackKey(key)))[fallbackKey(key)];
}

async function idbDelete(key) {
  try { await idbDeleteRaw(key); } catch { /* IndexedDB unavailable here */ }
  await api.storage.local.remove(fallbackKey(key));
  return true;
}

async function idbPutRaw(key, value) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, "readwrite");
    tx.objectStore(DB_STORE).put(value, key);
    tx.oncomplete = () => resolve(true);
    tx.onerror = () => reject(tx.error);
  });
}

async function idbGetRaw(key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, "readonly");
    const req = tx.objectStore(DB_STORE).get(key);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbDeleteRaw(key) {
  const db = await idb();
  return new Promise((resolve) => {
    const tx = db.transaction(DB_STORE, "readwrite");
    tx.objectStore(DB_STORE).delete(key);
    tx.oncomplete = () => resolve(true);
    tx.onerror = () => resolve(false);
  });
}

// "Is it loaded yet?" callers share one load. Each message used to start its own
// while the first was running: with OSV that is ~1 s and ~200 MB per copy, and a
// browser restart restoring a few tabs sends dozens of messages at once.
// Load, Clear and Update still call rebuildVulnStore() directly to pick up changes.
let storeReady = null;
function ensureVulnStore() {
  storeReady = storeReady || rebuildVulnStore().catch((e) => {
    storeReady = null;
    throw e;
  });
  return storeReady;
}

let storeGen = 0;
async function rebuildVulnStore() {
  const gen = ++storeGen;   // only the newest load may install its result
  const store = new VulnStore();
  const counts = {};
  for (const [key, label, Ctor] of [
    ["retire", "retire", RetireDB], ["osv", "osv", OsvDB], ["snyk", "snyk", SnykDB],
  ]) {
    try {
      const raw = await idbGet(key);
      if (!raw) continue;
      const db = new Ctor(raw);
      if (db.count) {
        store.add(label, db);
        counts[label] = db.count;
      }
    } catch (e) {
      console.warn("[jsinv] could not rebuild", key, e);
    }
  }
  if (gen === storeGen) {
    vulndb = store;
    dbInfo = { labels: store.labels(), counts };
  }
  return dbInfo;
}

/** Re-evaluate severities for everything already collected, in every tab. */
function rescoreAll() {
  for (const s of tabs.values()) {
    for (const f of s.findings) {
      if (f.version) f.vulns = vulndb.size ? vulndb.vulnsFor(f.component, f.version) : [];
    }
  }
}

// ------------------------------------------------------------------ one-click databases
// The two free sources, fetched straight from their publishers. Snyk stays a manual
// load: its data is proprietary and never downloadable.
const DB_SOURCES = {
  retire: "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v2.json",
  osv: "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
};
let dbJob = { running: false, kind: "", note: "", errors: {} };

async function dbMeta() {
  return (await api.storage.local.get("dbMeta")).dbMeta || {};
}

async function stampDb(kind, via) {
  const meta = await dbMeta();
  if (via) meta[kind] = { updated: Date.now(), via };
  else delete meta[kind];
  await api.storage.local.set({ dbMeta: meta });
}

async function fullDbInfo() {
  return { ...dbInfo, updated: await dbMeta(), job: { ...dbJob } };
}

// Progress goes to storage.session as it changes: the popup reads it, and the API
// call itself keeps a Chromium service worker alive through a long download.
let lastJobWrite = 0;
function jobNote(note) {
  dbJob.note = note;
  if (Date.now() - lastJobWrite > 1500) {
    lastJobWrite = Date.now();
    api.storage.session.set({ dbJob }).catch(() => {});
  }
}

async function downloadBlob(url, label) {
  const resp = await fetch(url, { cache: "no-store", credentials: "omit" });
  if (!resp.ok) throw new Error(`download failed: HTTP ${resp.status}`);
  const total = Number(resp.headers.get("content-length")) || 0;
  const reader = resp.body.getReader();
  const parts = [];
  let got = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    got += value.length;
    jobNote(total
      ? `${label}: download ${Math.round((got / total) * 100)}%`
      : `${label}: download ${(got / 1e6).toFixed(0)} MB`);
  }
  return new Blob(parts);
}

/** onlyMissing: the automatic first download - it never replaces a database the
 *  user loaded by hand while it was running. */
async function updateDatabases(kinds, { onlyMissing = false } = {}) {
  if (dbJob.running) return;
  dbJob = { running: true, kind: "", note: "Starting…", errors: {} };
  try {
    for (const kind of kinds) {
      if (!DB_SOURCES[kind]) continue;
      dbJob.kind = kind;
      try {
        const blob = await downloadBlob(DB_SOURCES[kind], DB_NAMES[kind]);
        let payload;
        if (kind === "retire") {
          payload = JSON.parse(await blob.text());
          if (!new RetireDB(payload).count) throw new Error("file held no records");
        } else {
          payload = [];
          let n = 0;
          for await (const rec of readZipJson(blob, () => {})) {
            const list = Array.isArray(rec) ? rec : [rec];
            for (const one of list) {
              const compact = OsvDB.compact(one);
              if (compact) payload.push(compact);
            }
            if (++n % 2000 === 0) jobNote(`OSV: reading ${n.toLocaleString("en")}`);
          }
          if (!payload.length) throw new Error("archive held no npm advisories");
        }
        if (onlyMissing && dbInfo.counts[kind]) continue;
        jobNote(`${DB_NAMES[kind]}: saving`);
        await idbPut(kind, payload);
        await stampDb(kind, "download");
      } catch (e) {
        dbJob.errors[kind] = String((e && e.message) || e);
      }
    }
    await rebuildVulnStore();
    rescoreAll();
    for (const tabId of tabs.keys()) badge(tabId);
  } finally {
    dbJob.running = false;
    dbJob.kind = "";
    dbJob.note = "";
    api.storage.session.set({ dbJob }).catch(() => {});
  }
}

/**
 * An install with no retire.js or OSV data fetches it by itself, so findings carry
 * CVEs from the first page. Runs on every service-worker start; offline, it tries
 * again at most hourly instead of on every wake.
 */
const AUTO_DB_RETRY_MS = 60 * 60 * 1000;
async function loadOrFetchDatabases() {
  await loadSettings();
  await ensureVulnStore();
  const missing = Object.keys(DB_SOURCES).filter((k) => !dbInfo.counts[k]);
  // Off = the extension contacts nothing but the target; Update now still works.
  if (!missing.length || dbJob.running || settings.autoDb === false) return;
  const { dbAutoTry = 0 } = await api.storage.local.get("dbAutoTry");
  if (Date.now() - dbAutoTry < AUTO_DB_RETRY_MS) return;
  await api.storage.local.set({ dbAutoTry: Date.now() });
  await updateDatabases(missing, { onlyMissing: true });
}

// ------------------------------------------------------------------ Burp sync
// Burp's findings are pulled from the Burp extension's loopback endpoint and kept in
// storage.local until the user clears them: Burp restarting, the browser
// restarting, or the target going away does not lose what was found.
const CONF_RANK = { high: 0, medium: 1, low: 2 };
const MAX_BURP_LOCATIONS = 200;
let burpState = { lastOk: 0, lastTry: 0, error: "", total: 0 };

const locKey = (l) => `${l.file}|${l.line}|${l.col}|${l.method}`;

function locHost(loc) {
  try {
    return new URL(String((loc && loc.file) || "").split(" -> ")[0]).host;
  } catch {
    return "";
  }
}

/** Fold one Burp payload into the kept store; nothing already kept is dropped. */
function mergeBurp(store, rows) {
  for (const r of Array.isArray(rows) ? rows : []) {
    if (!r || typeof r.component !== "string" || !r.component) continue;
    const version = typeof r.version === "string" ? r.version : "";
    const key = `${r.component.toLowerCase()}|${version}`;
    const cur = store[key] || (store[key] = {
      component: r.component, version, confidence: "low",
      methods: [], locations: [], burpVulns: [],
    });
    if (CONF_RANK[r.confidence] < CONF_RANK[cur.confidence]) cur.confidence = r.confidence;
    cur.methods = [...new Set([...cur.methods, ...(r.methods || []).map(String)])];
    const seen = new Set(cur.locations.map(locKey));
    for (const l of r.locations || []) {
      if (cur.locations.length >= MAX_BURP_LOCATIONS) break;
      if (!l || typeof l.file !== "string") continue;
      const loc = { file: l.file, line: l.line | 0, col: l.col | 0,
        evidence: String(l.evidence || "").slice(0, 400), method: String(l.method || "burp") };
      if (!seen.has(locKey(loc))) {
        seen.add(locKey(loc));
        cur.locations.push(loc);
      }
    }
    if (Array.isArray(r.vulnerabilities) && r.vulnerabilities.length) {
      cur.burpVulns = r.vulnerabilities;
    }
  }
  return store;
}

async function syncBurp() {
  const pair = parsePairing(settings.burpPairing);
  if (!settings.burpSync || !pair) return burpState;
  burpState.lastTry = Date.now();
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 5000);
  try {
    const resp = await fetch(`${pair.url}/v1/findings`, {
      headers: { "X-Jsinv-Token": pair.token },
      cache: "no-store", credentials: "omit", signal: ctl.signal,
    });
    if (resp.status === 401) throw new Error("Burp rejected the pairing code. Copy it again from Burp.");
    if (!resp.ok) throw new Error(`Burp answered HTTP ${resp.status}`);
    const data = await resp.json();
    const store = (await api.storage.local.get("burpRows")).burpRows || {};
    mergeBurp(store, data.rows);
    await api.storage.local.set({ burpRows: store });
    // Burp's Target > Scope rides along (2.3.5+ / 3.0 beta 2+); older Burp builds send none.
    const scope = data.scope && typeof data.scope === "object" ? data.scope : null;
    burpState = { ...burpState, lastOk: Date.now(), error: "", total: Object.keys(store).length, scope };
  } catch (e) {
    burpState.error = e && e.name === "AbortError" ? "Burp did not answer in time"
      : /fetch|network/i.test(String(e)) ? "Burp is not reachable. Is Tools > Browser sync on?"
      : String((e && e.message) || e);
  } finally {
    clearTimeout(timer);
  }
  await api.storage.local.set({ burpState });
  return burpState;
}

let burpLoaded = false;
const BURP_MSGS = new Set(["getInventory", "dbInfo", "getSettings", "setSettings",
  "burpSync", "clearBurp"]);
async function loadBurpState() {
  burpLoaded = true;
  scheduleBurp();
  const got = await api.storage.local.get(["burpState", "burpRows"]);
  if (got.burpState) burpState = got.burpState;
  burpState.total = Object.keys(got.burpRows || {}).length;
}

function scheduleBurp() {
  if (!api.alarms) return;
  if (settings.burpSync && parsePairing(settings.burpPairing)) {
    api.alarms.create("burpSync", { periodInMinutes: 1 });
  } else {
    api.alarms.clear("burpSync");
  }
}

if (api.alarms) {
  api.alarms.onAlarm.addListener(async (alarm) => {
    if (alarm.name !== "burpSync") return;
    await loadSettings();
    await syncBurp();
  });
}

/** Kept Burp rows that were seen on this page's host, scored with the local databases. */
async function burpRowsFor(origin) {
  let host = "";
  try { host = new URL(origin).host; } catch { return []; }
  const store = (await api.storage.local.get("burpRows")).burpRows || {};
  const out = [];
  for (const r of Object.values(store)) {
    const locations = r.locations.filter((l) => locHost(l) === host);
    if (!locations.length) continue;
    let vulns = r.version && vulndb.size ? vulndb.vulnsFor(r.component, r.version) : [];
    if (!vulns.length) vulns = r.burpVulns || [];
    out.push({ ...r, locations, vulns });
  }
  return out;
}

function burpInfo(here) {
  return {
    enabled: !!settings.burpSync, paired: !!parsePairing(settings.burpPairing),
    lastOk: burpState.lastOk, error: burpState.error, total: burpState.total, here,
  };
}

// ------------------------------------------------------------------ fetching
async function fetchText(url, redirect = "follow") {
  try {
    // credentials:"include" so authenticated chunks are reachable - the browser's
    // own session is the whole advantage of scanning from inside it.
    const resp = await fetch(url, { credentials: "include", redirect });
    if (resp.type === "opaqueredirect") return { status: 0, body: "", type: "", redirectBlocked: true };
    if (!resp.ok) return { status: resp.status, body: "", type: "" };
    const type = resp.headers.get("content-type") || "";
    const reader = resp.body && resp.body.getReader ? resp.body.getReader() : null;
    if (!reader) {
      const body = await resp.text();
      return { status: resp.status, body: body.slice(0, MAX_BODY), type, finalUrl: resp.url };
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
      if (total > MAX_BODY) {
        try { await reader.cancel(); } catch { /* ignore */ }
        break;
      }
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c.subarray(0, Math.min(c.length, total - off)), off);
      off += c.length;
      if (off >= total) break;
    }
    return {
      status: resp.status, type, finalUrl: resp.url, redirected: resp.redirected,
      body: new TextDecoder("utf-8", { fatal: false }).decode(merged),
    };
  } catch (e) {
    return { status: 0, body: "", type: "", error: String(e) };
  }
}

function kindOf(url, ctype = "") {
  const path = (url.split("?")[0] || "").toLowerCase();
  const t = (ctype || "").toLowerCase();
  if (path.endsWith(".map") || t.includes("sourcemap")) return "map";
  if (/\.(m?js|cjs)$/.test(path) || t.includes("javascript") || t.includes("ecmascript")) return "js";
  if (path.endsWith(".css") || t.includes("text/css")) return "css";
  if (path.endsWith(".json") || t.includes("application/json")) return "json";
  if (path.endsWith("/") || /\.html?$/.test(path) || t.includes("text/html")) return "html";
  return "other";
}

// ------------------------------------------------------------------ analysis
function addFindings(state, findings, origin) {
  if (!findings || !findings.length) return;
  for (const f of findings) {
    if (state.findings.length >= MAX_FINDINGS) {
      if (!state.findingsCapped) {
        state.findingsCapped = true;
        state.errors.push(`findings capped at ${MAX_FINDINGS}; inventory is incomplete`);
      }
      return;
    }
    f.origin = f.origin || origin;
    if (vulndb.size && f.version && (!f.vulns || !f.vulns.length)) {
      f.vulns = vulndb.vulnsFor(f.component, f.version);
    }
    state.findings.push(f);
  }
}

// sourcemap: the declared one, or a blind probe when the comment was stripped
async function followSourcemap(tabId, state, url, kind, body, depth) {
  if (!settings.fetchMaps || kind !== "js") return;
  const declared = sourcemapUrl(body);
  let target;
  try {
    target = declared ? new URL(declared, url).href : url.split("?")[0] + ".map";
  } catch {
    noteError(state, `${url}: malformed source map URL ${declared.slice(0, 120)}`);
    return;
  }
  if (!state.seen.has(target)) await analyzeDiscovered(tabId, target, depth + 1);
}

// manifests and service workers list assets the user never triggered
async function followManifest(tabId, state, url, kind, body, depth) {
  if (kind !== "json" && !/sw\.js|service-worker|precache/i.test(url)) return;
  const targets = [];
  for (const asset of manifestAssets(body)) {
    try {
      const abs = new URL(asset, url).href;
      if (ASSET_EXT.test(abs) && !state.seen.has(abs)) targets.push(abs);
    } catch { /* ignore malformed entries */ }
  }
  // A manifest can list hundreds of chunks. One at a time made a scan take
  // several times longer than the network required.
  await inBatches(targets, FETCH_CONCURRENCY,
    (abs) => analyzeDiscovered(tabId, abs, depth + 1));
}

// Next.js build manifest, from the buildId in __NEXT_DATA__
async function followNextBuild(tabId, state, url, body, depth) {
  const nx = RE_NEXT_BUILDID.exec(body);
  if (!nx) return;
  const root = new URL(url).origin;
  for (const suffix of ["_buildManifest.js", "_ssgManifest.js"]) {
    const u = `${root}/_next/static/${nx[1]}/${suffix}`;
    if (!state.seen.has(u)) await analyzeDiscovered(tabId, u, depth + 1);
  }
}

// client-side redirects: a "redirecting..." page carries its own scripts
async function followClientRedirects(tabId, state, url, kind, body, depth) {
  if (kind !== "html") return;
  for (const raw of extractRedirects(body)) {
    try {
      const target = new URL(raw, url).href;
      if (target === url) continue;
      noteRedirect(tabId, url, "client", target);
      // Follow it: no HTTP client does, so without this the scan stops at a
      // one-line "redirecting..." page and never reaches the real application.
      if (!state.seen.has(target.split("#")[0])) {
        await analyzeDiscovered(tabId, target, depth + 1);
      }
    } catch { /* ignore */ }
  }
}

/** Fingerprint one asset, then follow what it points at. */
async function analyzeUrl(tabId, url, depth = 0, redirect = "follow", hops = 0) {
  const state = tabState(tabId);
  const key = url.split("#")[0];
  // Before "seen": unticking In-scope only and pressing Scan must still work.
  if (outOfScope(state)) return;
  if (state.seen.has(key)) return;
  if (SKIP_EXT.test(key)) return;
  state.seen.add(key);
  state.scanning++;
  try {
    const { status, body, type, error, finalUrl, redirected, redirectBlocked } = await fetchText(url, redirect);
    if (error) noteError(state, `${url}: ${error}`);
    if (redirectBlocked) {
      const target = await ownRedirectTarget(url);
      if (target && hops < MAX_HOPS) {
        noteRedirect(tabId, url, "3xx", target);
        // Same depth: a hop is the same asset, moved. Scope is checked again here.
        await analyzeDiscovered(tabId, new URL(target, url).href, depth, hops + 1);
      } else {
        state.outOfScope = (state.outOfScope || 0) + 1;
      }
    }
    if (!body) return;
    // fetch() will not expose intermediate hops (redirect:"manual" yields an opaque
    // response with no Location), so record the endpoints we can see.
    if (redirected && finalUrl && finalUrl !== url) {
      noteRedirect(tabId, url, "3xx", finalUrl);
      state.seen.add(finalUrl.split("#")[0]);
    }
    const kind = kindOf(url, type);
    state.assets.push({ url, kind, bytes: body.length, status });
    // R4: nothing fails silently. detect() cuts the text at scanLimit, so
    // anything past that point is invisible unless the popup says so.
    if (body.length > settings.scanLimit) {
      noteError(state,
        `${url}: ${body.length} B, only the first ${settings.scanLimit} B scanned `
        + "(raise the scan limit in Settings)");
    }

    addFindings(state, detectPath(url), "static");

    const isMap = kind === "map" || body.trimStart().startsWith('{"version":3');
    if (isMap) {
      const { findings, sources } = detectSourcemap(body, url);
      addFindings(state, findings, "sourcemap");
      for (const [name, text] of sources) {
        const label = `${url} -> ${name}`;
        addFindings(state, detect(text, label, { presence: false, scanLimit: settings.scanLimit }),
          "sourcemap");
        addFindings(state, vulndb.scanSignatures(label, text), "sourcemap");
      }
      return;
    }

    addFindings(state, detect(body, url, { scanLimit: settings.scanLimit }), "static");
    addFindings(state, vulndb.scanSignatures(url, body), "static");
    if (kind === "html") addFindings(state, detectHtmlExtras(body, url), "static");

    // One after another, in this order: each marks what it fetched as seen.
    // Maps go one level deeper than the rest, or scripts that only a manifest lists
    // never get theirs read; a map itself ends above, so this stays bounded.
    if (depth > 2) return;
    await followSourcemap(tabId, state, url, kind, body, depth);
    if (depth === 2) return;
    await followManifest(tabId, state, url, kind, body, depth);
    await followNextBuild(tabId, state, url, body, depth);
    await followClientRedirects(tabId, state, url, kind, body, depth);
  } finally {
    state.scanning--;
    void persist(tabId);
  }
}

function manifestAssets(body) {
  const out = new Set();
  if (!body) return out;
  try {
    const stack = [JSON.parse(body)];
    while (stack.length) {
      const cur = stack.pop();
      if (Array.isArray(cur)) stack.push(...cur);
      else if (cur && typeof cur === "object") stack.push(...Object.values(cur));
      else if (typeof cur === "string" && ASSET_EXT.test(cur)) out.add(cur);
    }
    return out; // JSON keys are names ("742.chunk.js"), not paths: skip the sweep
  } catch { /* not JSON: fall through to the string sweep */ }
  const re = /["']([^"']{2,300}?\.(?:m?js|css|json|map)(?:\?[^"']{0,80})?)["']/g;
  let m;
  while ((m = re.exec(body)) !== null) out.add(m[1]);
  return out;
}

async function probeManifests(tabId, origin) {
  if (!settings.probeManifests || !origin) return;
  // 16 blind probes one after another cost 16 round trips before the badge
  // could update. They are independent, so run them a few at a time.
  await inBatches(MANIFEST_PATHS, FETCH_CONCURRENCY,
    (path) => analyzeDiscovered(tabId, origin + path, 1));
}

// ------------------------------------------------------------------ persistence
let persistTimer = null;
// Every tab waiting to be written. A single pending tabId meant the timer only
// ever wrote the FIRST tab that asked: with two tabs scanning, the second one's
// calls returned early, were never rescheduled, and its findings vanished the
// next time MV3 recycled the worker.
const persistDirty = new Set();

function persist(tabId) {
  // Coalesce writes: analysis fires many small updates and storage.session is
  // slower than the scan loop.
  persistDirty.add(tabId);
  if (persistTimer) return Promise.resolve();
  persistTimer = setTimeout(async () => {
    persistTimer = null;
    const due = [...persistDirty];
    persistDirty.clear();
    for (const id of due) {
      try {
        const s = tabs.get(id);
        if (!s) continue;
        await api.storage.session.set({
          [`tab:${id}`]: {
            origin: s.origin, findings: s.findings, assets: s.assets,
            runtime: s.runtime, redirects: s.redirects, navigations: s.navigations || [],
            errors: s.errors.slice(0, 20),
          },
        });
      } catch { /* session storage is best-effort */ }
    }
  }, 400);
  return Promise.resolve();
}

async function restore(tabId) {
  try {
    const got = await api.storage.session.get(`tab:${tabId}`);
    const saved = got[`tab:${tabId}`];
    if (!saved) return null;
    const s = tabState(tabId);
    if (!s.findings.length && saved.findings) {
      s.findings = saved.findings;
      s.assets = saved.assets || [];
      s.runtime = saved.runtime || null;
      s.redirects = saved.redirects || [];
      s.navigations = saved.navigations || [];
      s.origin = saved.origin || null;
      for (const a of s.assets) s.seen.add(a.url.split("#")[0]);
    }
    return s;
  } catch {
    return null;
  }
}

const badgeTimers = new Map();

/**
 * Update the toolbar count.
 *
 * Debounced, because this used to run a full consolidate() after EVERY completed
 * request: ~12 ms over 4,800 findings, repeated once per asset, which is seconds
 * of pure rollup on a heavy page and grows as findings grow. It is a toolbar
 * number, not a live readout, so a trailing update is plenty.
 */
function badge(tabId) {
  if (badgeTimers.has(tabId)) return;
  badgeTimers.set(tabId, setTimeout(() => {
    badgeTimers.delete(tabId);
    const s = tabs.get(tabId);
    if (!s) return;
    const rows = outOfScope(s) ? [] : consolidate(s.findings);
    const vulnCount = rows.filter((r) => r.vulns.length).length;
    const text = vulnCount ? String(vulnCount) : (rows.length ? String(rows.length) : "");
    const color = vulnCount ? "#b3261e" : "#5f6368";
    try {
      api.action.setBadgeText({ tabId, text });
      api.action.setBadgeBackgroundColor({ tabId, color });
    } catch { /* tab may have closed */ }
  }, 300));
}

// ------------------------------------------------------------------ listeners
api.webRequest.onCompleted.addListener(
  (details) => {
    wrLog.push(`completed type=${details.type} tab=${details.tabId} ${details.statusCode} ${details.url}`);
    if (wrLog.length > 200) wrLog.shift();
    if (details.tabId < 0 || !settings.autoScan) return;
    const url = details.url;
    if (!/^https?:/.test(url) || SKIP_EXT.test(url)) return;
    const prev = tabState(details.tabId);
    if (details.type === "main_frame") {
      let origin = null;
      try {
        origin = new URL(url).origin;
      } catch { /* ignore */ }
      // Only a different host starts a fresh inventory. Keeping state across
      // same-origin navigations is what preserves a redirect chain's interstitial
      // pages, and it matches how the tool is used: everything seen on this host.
      if (prev.origin && origin && prev.origin !== origin) {
        tabs.set(details.tabId, newTabState(origin, { redirects: prev.redirects }));
      }
      const st = tabState(details.tabId);
      st.origin = origin || st.origin;
      noteNavigation(details.tabId, url);
      void (async () => {
        await analyzeUrl(details.tabId, url);
        await probeManifests(details.tabId, st.origin);
        badge(details.tabId);
      })();
      return;
    }
    // The asset is fetched again: never turn the page's POST (checkout, delete) into a GET.
    if (details.method !== "GET") return;
    if (!ASSET_EXT.test(url) && !/javascript|json|css/i.test(details.type)) {
      if (!["script", "stylesheet", "xmlhttprequest", "other"].includes(details.type)) return;
    }
    void (async () => {
      await analyzeUrl(details.tabId, url);
      badge(details.tabId);
    })();
  },
  { urls: ["http://*/*", "https://*/*"] }
);

// HTTP redirect chain: each hop is a page in its own right. An SSO or consent
// interstitial loads its own scripts, and those libraries are part of the attack
// surface even though the browser leaves the page in milliseconds.
api.webRequest.onBeforeRedirect.addListener(
  (details) => {
    wrLog.push(`redirect type=${details.type} tab=${details.tabId} ${details.statusCode} ${details.url} -> ${details.redirectUrl}`);
    if (wrLog.length > 200) wrLog.shift();
    if (details.tabId < 0) {
      noteOwnRedirect(details.url, details.redirectUrl);
      return;
    }
    // via noteRedirect, not a bare push: it drops the meaningless X -> X hops
    // and caps the list, and a redirect loop on a half-broken SSO would
    // otherwise append an entry per hop, for ever, into session storage.
    noteRedirect(details.tabId, details.url, details.statusCode, details.redirectUrl);
    if (details.type === "main_frame" && settings.autoScan) {
      void analyzeUrl(details.tabId, details.url);
    }
  },
  { urls: ["http://*/*", "https://*/*"] }
);

// Firefox reports no onBeforeRedirect for a fetch that will not follow the hop
// itself, so read where it points from the response headers.
api.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId >= 0 || details.statusCode < 300 || details.statusCode > 399) return;
    const loc = (details.responseHeaders || []).find((h) => h.name.toLowerCase() === "location");
    if (!loc || !loc.value) return;
    try {
      noteOwnRedirect(details.url, new URL(loc.value, details.url).href);
    } catch { /* malformed Location: not followed */ }
  },
  { urls: ["http://*/*", "https://*/*"] },
  ["responseHeaders"]
);

// Committed navigations, with their redirect provenance. More reliable than
// webRequest for chains, and it tells us WHY a document was reached.
api.webNavigation.onCommitted.addListener((d) => {
  if (d.tabId < 0 || d.frameId !== 0) return;
  if (!/^https?:/.test(d.url || "")) return;
  const quals = d.transitionQualifiers || [];
  const isRedirect = quals.includes("server_redirect") || quals.includes("client_redirect");
  const st = tabState(d.tabId);
  // The previous DIFFERENT document is the hop's origin; comparing against the last
  // entry alone produced bogus "X -> X" rows.
  const prevNav = (st.navigations || []).filter((u) => u !== d.url).pop();
  noteNavigation(d.tabId, d.url);
  if (isRedirect && prevNav) {
    noteRedirect(d.tabId, prevNav, quals.includes("server_redirect") ? "3xx" : "client", d.url);
  }
  if (settings.autoScan) {
    void (async () => {
      await analyzeUrl(d.tabId, d.url);
      badge(d.tabId);
    })();
  }
});

api.tabs.onRemoved.addListener((tabId) => {
  tabs.delete(tabId);
  api.storage.session.remove(`tab:${tabId}`).catch(() => {});
});

api.runtime.onMessage.addListener((msg, sender, respond) => {
  (async () => {
    await loadSettings();
    await ensureVulnStore();
    // Only the messages that show Burp state pay for loading it; pageSeen and the
    // collector run during a cold start, where every await risks the first page.
    if (!burpLoaded && BURP_MSGS.has(msg && msg.type)) await loadBurpState();

    switch (msg && msg.type) {
      case "runtime": {
        // The MAIN-world collector's sweep: runtime versions plus the real asset list.
        const tabId = sender.tab && sender.tab.id;
        if (tabId == null) return respond({ ok: false });
        const s = tabState(tabId);
        if (outOfScope(s)) return respond({ ok: true, skipped: "out of scope" });
        s.runtime = msg.data;
        const { findings, urls } = detectRuntime(msg.data);
        // Drop previous runtime findings so repeat sweeps do not pile up.
        s.findings = s.findings.filter((f) => f.origin !== "runtime");
        addFindings(s, findings, "runtime");
        if (settings.autoScan) {
          // This list arrives over the page-visible postMessage channel, so any
          // script on the page can shape it. analyzeDiscovered applies the scope
          // check, which is what stops a hostile page choosing where an
          // authenticated scanner goes. See bridge.js.
          const fresh = urls.filter((u) => ASSET_EXT.test(u) && !s.seen.has(u.split("#")[0]));
          void inBatches(fresh, FETCH_CONCURRENCY, (u) => analyzeDiscovered(tabId, u));
        }
        badge(tabId);
        await persist(tabId);
        return respond({ ok: true, components: findings.length, resources: urls.length });
      }

      case "retireFuncs": {
        // bridge.js asks once per page for retire.js's in-page version reads; the
        // collector evaluates them without eval (see collector.js, evalRead).
        const tabId = sender.tab && sender.tab.id;
        if (tabId != null && outOfScope(tabState(tabId))) return respond({ funcs: [] });
        const funcs = vulndb ? vulndb.sources.flatMap(([, db]) => db.funcs || []) : [];
        return respond({ funcs });
      }

      case "pageSeen": {
        // From bridge.js at document_start. Survives a cold service worker, so this
        // is what guarantees every document in a redirect chain gets fingerprinted.
        const tabId = sender.tab && sender.tab.id;
        const url = msg.url;
        if (tabId == null || !/^https?:/.test(url || "")) return respond({ ok: false });
        const st = tabState(tabId);
        try {
          const origin = new URL(url).origin;
          if (st.origin && st.origin !== origin) {
            // genuinely a different host: start a fresh inventory, keep the chain
            tabs.set(tabId, newTabState(origin,
              { redirects: st.redirects, navigations: st.navigations || [] }));
          }
          tabState(tabId).origin = origin;
        } catch { /* ignore */ }
        noteNavigation(tabId, url);
        if (settings.autoScan) {
          void (async () => {
            await analyzeUrl(tabId, url);
            await probeManifests(tabId, tabState(tabId).origin);
            badge(tabId);
          })();
        }
        return respond({ ok: true });
      }

      case "getInventory": {
        const tabId = msg.tabId;
        await restore(tabId);
        const s = tabState(tabId);
        const rows = consolidate(s.findings).map((r) => ({
          component: r.component, version: r.version, confidence: r.confidence,
          methods: [...r.methods], origins: [...r.origins],
          hit_count: r.locations.length, locations: r.locations,
          vulns: r.vulns,
        }));
        // Burp's kept findings for this host join the page's own, marked "burp".
        const byKey = new Map(rows.map((r) => [`${r.component.toLowerCase()}|${r.version}`, r]));
        const fromBurp = await burpRowsFor(s.origin);
        for (const b of fromBurp) {
          const key = `${b.component.toLowerCase()}|${b.version}`;
          const cur = byKey.get(key);
          if (cur) {
            if (!cur.origins.includes("burp")) cur.origins.push("burp");
            cur.methods = [...new Set([...cur.methods, ...b.methods])];
            cur.locations = cur.locations.concat(b.locations);
            if (!cur.vulns.length) cur.vulns = b.vulns;
          } else {
            const row = { component: b.component, version: b.version, confidence: b.confidence,
              methods: b.methods, origins: ["burp"], locations: b.locations, vulns: b.vulns };
            rows.push(row);
            byKey.set(key, row);
          }
        }
        for (const r of rows) {
          r.hit_count = r.locations.length;
          r.max_severity = severityLabel(maxSeverity(r.vulns));
          r.max_severity_rank = r.vulns.length ? maxSeverity(r.vulns) : "";
        }
        // Hidden, not deleted: unticking In-scope only brings them back.
        const scope = scopeOf(s);
        scope.hidden = scope.on && scope.inScope === false ? rows.length : 0;
        if (scope.hidden) rows.length = 0;
        return respond({
          ok: true, rows, scope,
          assets: s.assets, redirects: s.redirects, navigations: s.navigations || [],
          scanning: s.scanning, outOfScope: s.outOfScope || 0,
          origin: s.origin, dbInfo: await fullDbInfo(), errors: s.errors.slice(0, 10),
          runtimeSeen: !!s.runtime, settings, burp: burpInfo(fromBurp.length),
        });
      }

      case "updateDbs": {
        // Answer at once: the popup may close mid-download, the job carries on here.
        void updateDatabases(msg.kinds || ["retire", "osv"]);
        return respond({ ok: true, dbInfo: await fullDbInfo() });
      }

      case "burpSync": {
        await syncBurp();
        return respond({ ok: true, burp: burpInfo(0) });
      }

      case "clearBurp": {
        await api.storage.local.remove("burpRows");
        burpState = { ...burpState, total: 0 };
        await api.storage.local.set({ burpState });
        return respond({ ok: true, burp: burpInfo(0) });
      }

      case "rescan": {
        const tabId = msg.tabId;
        const s = tabState(tabId);
        s.seen = new Set();
        s.findings = [];
        s.assets = [];
        s.redirects = [];
        s.errors = [];
        try {
          await api.tabs.sendMessage(tabId, { type: "rescanPage" });
        } catch { /* content script may not be injected on this page */ }
        const tab = await api.tabs.get(tabId).catch(() => null);
        if (tab && /^https?:/.test(tab.url || "")) {
          s.origin = new URL(tab.url).origin;
          await analyzeUrl(tabId, tab.url);
          await probeManifests(tabId, s.origin);
        }
        badge(tabId);
        return respond({ ok: true });
      }

      case "deepScan": {
        // Re-probe manifests AND re-fetch every asset the page reported. The
        // seen-set used to be refilled with exactly those assets first, which
        // guaranteed every one of them was skipped: the button's headline job
        // was a no-op and only new manifest chunks were ever scanned.
        const tabId = msg.tabId;
        const s = tabState(tabId);
        const known = s.assets.map((a) => a.url);
        s.seen = new Set();
        await probeManifests(tabId, s.origin);
        await inBatches(known, FETCH_CONCURRENCY, (u) => analyzeDiscovered(tabId, u));
        if (s.runtime) {
          const scripts = (s.runtime.scripts || []).filter((u) => ASSET_EXT.test(u));
          await inBatches(scripts, FETCH_CONCURRENCY, (u) => analyzeDiscovered(tabId, u));
        }
        badge(tabId);
        return respond({ ok: true, assets: s.assets.length });
      }

      case "loadDb": {
        // msg.kind: retire | osv | snyk ; msg.payload: parsed JSON
        try {
          await idbPut(msg.kind, msg.payload);
          await rebuildVulnStore();
          await stampDb(msg.kind, "file");
          rescoreAll();
          for (const tabId of tabs.keys()) badge(tabId);
          return respond({ ok: true, dbInfo: await fullDbInfo() });
        } catch (e) {
          return respond({ ok: false, error: String(e) });
        }
      }

      case "clearDb": {
        await idbDelete(msg.kind);
        await rebuildVulnStore();
        await stampDb(msg.kind, null);
        rescoreAll();
        return respond({ ok: true, dbInfo: await fullDbInfo() });
      }

      case "getDebug":
        return respond({ ok: true, wrLog, tabIds: [...tabs.keys()],
          states: [...tabs.entries()].map(([id, st]) => ({
            id, origin: st.origin, findings: st.findings.length,
            assets: st.assets.length, redirects: st.redirects.length,
            navigations: st.navigations || [], seen: st.seen.size })) });

      case "dbInfo":
        return respond({ ok: true, dbInfo: await fullDbInfo(), burp: burpInfo(0) });

      case "setSettings": {
        settings = { ...settings, ...(msg.settings || {}) };
        await api.storage.local.set({ settings });
        scheduleBurp();
        if (settings.burpSync) await syncBurp();
        return respond({ ok: true, settings, burp: burpInfo(0) });
      }

      case "download": {
        // Firefox: a blob URL made in the popup dies when the save dialog closes
        // the popup, so the event page makes it. A Chromium service worker has no
        // URL.createObjectURL; the popup then saves it itself (it stays open).
        if (typeof URL.createObjectURL !== "function") {
          return respond({ ok: false, reason: "no-blob" });
        }
        const url = URL.createObjectURL(new Blob([msg.text], { type: msg.mime || "text/plain" }));
        try {
          await api.downloads.download({ url, filename: msg.name, saveAs: true });
        } catch (exc) {
          // Cancelling the save dialog lands here too; that is not an error to show.
          if (!/cancel/i.test(String(exc && exc.message))) {
            URL.revokeObjectURL(url);
            return respond({ ok: false, error: String(exc && exc.message || exc) });
          }
        }
        setTimeout(() => URL.revokeObjectURL(url), 60_000);
        return respond({ ok: true });
      }

      case "getSettings":
        return respond({ ok: true, settings, burp: burpInfo(0),
          pairingValid: !!parsePairing(settings.burpPairing) });

      case "collectorError":
        return respond({ ok: true });

      default:
        return respond({ ok: false, error: "unknown message" });
    }
  })();
  return true; // async respond
});

api.runtime.onInstalled.addListener(() => {
  void loadSettings();
  void ensureVulnStore();
});
api.runtime.onStartup.addListener(() => {
  void loadSettings();
  void ensureVulnStore();
});

void loadOrFetchDatabases();   // loads settings first: autoDb decides
