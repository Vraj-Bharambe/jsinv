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
import { api } from "./platform.js";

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
};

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
async function analyzeDiscovered(tabId, url, depth = 0) {
  const state = tabState(tabId);
  if (!inScope(url, state)) {
    state.outOfScope = (state.outOfScope || 0) + 1;
    return;
  }
  await analyzeUrl(tabId, url, depth);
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

function tabState(tabId) {
  let s = tabs.get(tabId);
  if (!s) {
    s = {
      origin: null, findings: [], seen: new Set(), assets: [],
      runtime: null, redirects: [], scanning: 0, errors: [],
    };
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

async function idbPut(key, value) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, "readwrite");
    tx.objectStore(DB_STORE).put(value, key);
    tx.oncomplete = () => resolve(true);
    tx.onerror = () => reject(tx.error);
  });
}

async function idbGet(key) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(DB_STORE, "readonly");
    const req = tx.objectStore(DB_STORE).get(key);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbDelete(key) {
  const db = await idb();
  return new Promise((resolve) => {
    const tx = db.transaction(DB_STORE, "readwrite");
    tx.objectStore(DB_STORE).delete(key);
    tx.oncomplete = () => resolve(true);
    tx.onerror = () => resolve(false);
  });
}

async function rebuildVulnStore() {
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
  vulndb = store;
  dbInfo = { labels: store.labels(), counts };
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

// ------------------------------------------------------------------ fetching
async function fetchText(url) {
  try {
    // credentials:"include" so authenticated chunks are reachable - the browser's
    // own session is the whole advantage of scanning from inside it.
    const resp = await fetch(url, { credentials: "include", redirect: "follow" });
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

/** Fingerprint one asset, then follow what it points at. */
async function analyzeUrl(tabId, url, depth = 0) {
  const state = tabState(tabId);
  const key = url.split("#")[0];
  if (state.seen.has(key)) return;
  if (SKIP_EXT.test(key)) return;
  state.seen.add(key);
  state.scanning++;
  try {
    const { status, body, type, error, finalUrl, redirected } = await fetchText(url);
    if (error) state.errors.push(`${url}: ${error}`);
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
      state.errors.push(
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

    if (depth >= 2) return;

    // sourcemap: the declared one, or a blind probe when the comment was stripped
    if (settings.fetchMaps && (kind === "js")) {
      const declared = sourcemapUrl(body);
      const target = declared
        ? new URL(declared, url).href
        : url.split("?")[0] + ".map";
      if (!state.seen.has(target)) await analyzeDiscovered(tabId, target, depth + 1);
    }

    // manifests and service workers list assets the user never triggered
    if (kind === "json" || /sw\.js|service-worker|precache/i.test(url)) {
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
    const nx = RE_NEXT_BUILDID.exec(body);
    if (nx) {
      const root = new URL(url).origin;
      for (const suffix of ["_buildManifest.js", "_ssgManifest.js"]) {
        const u = `${root}/_next/static/${nx[1]}/${suffix}`;
        if (!state.seen.has(u)) await analyzeDiscovered(tabId, u, depth + 1);
      }
    }

    // client-side redirects: a "redirecting..." page carries its own scripts
    if (kind === "html") {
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
    const rows = consolidate(s.findings);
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
    const state = tabState(details.tabId);
    if (details.type === "main_frame") {
      let origin = null;
      try {
        origin = new URL(url).origin;
      } catch { /* ignore */ }
      const prev = tabs.get(details.tabId);
      // Only a different host starts a fresh inventory. Keeping state across
      // same-origin navigations is what preserves a redirect chain's interstitial
      // pages, and it matches how the tool is used: everything seen on this host.
      if (!prev || (prev.origin && origin && prev.origin !== origin)) {
        tabs.set(details.tabId, {
          origin, findings: [], seen: new Set(), assets: [],
          runtime: null, redirects: prev ? prev.redirects : [], scanning: 0, errors: [],
        });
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
    if (!ASSET_EXT.test(url) && !/javascript|json|css/i.test(details.type)) {
      if (!["script", "stylesheet", "xmlhttprequest", "other"].includes(details.type)) return;
    }
    void (async () => {
      await analyzeUrl(details.tabId, url);
      badge(details.tabId);
    })();
    void state;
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
    if (details.tabId < 0) return;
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
    if (!vulndb.size) await rebuildVulnStore();

    switch (msg && msg.type) {
      case "runtime": {
        // The MAIN-world collector's sweep: runtime versions plus the real asset list.
        const tabId = sender.tab && sender.tab.id;
        if (tabId == null) return respond({ ok: false });
        const s = tabState(tabId);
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
            tabs.set(tabId, {
              origin, findings: [], seen: new Set(), assets: [], runtime: null,
              redirects: st.redirects, scanning: 0, errors: [],
              navigations: st.navigations || [],
            });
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
          max_severity: severityLabel(maxSeverity(r.vulns)),
          max_severity_rank: r.vulns.length ? maxSeverity(r.vulns) : "",
        }));
        return respond({
          ok: true, rows,
          assets: s.assets, redirects: s.redirects, navigations: s.navigations || [],
          scanning: s.scanning, outOfScope: s.outOfScope || 0,
          origin: s.origin, dbInfo, errors: s.errors.slice(0, 10),
          runtimeSeen: !!s.runtime, settings,
        });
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
          const info = await rebuildVulnStore();
          rescoreAll();
          for (const tabId of tabs.keys()) badge(tabId);
          return respond({ ok: true, dbInfo: info });
        } catch (e) {
          return respond({ ok: false, error: String(e) });
        }
      }

      case "clearDb": {
        await idbDelete(msg.kind);
        const info = await rebuildVulnStore();
        rescoreAll();
        return respond({ ok: true, dbInfo: info });
      }

      case "getDebug":
        return respond({ ok: true, wrLog, tabIds: [...tabs.keys()],
          states: [...tabs.entries()].map(([id, st]) => ({
            id, origin: st.origin, findings: st.findings.length,
            assets: st.assets.length, redirects: st.redirects.length,
            navigations: st.navigations || [], seen: st.seen.size })) });

      case "dbInfo":
        return respond({ ok: true, dbInfo });

      case "setSettings": {
        settings = { ...settings, ...(msg.settings || {}) };
        await api.storage.local.set({ settings });
        return respond({ ok: true, settings });
      }

      case "getSettings":
        return respond({ ok: true, settings });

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
  void rebuildVulnStore();
});
api.runtime.onStartup.addListener(() => {
  void loadSettings();
  void rebuildVulnStore();
});

void loadSettings();
void rebuildVulnStore();
