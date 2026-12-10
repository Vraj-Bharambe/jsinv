// popup.js - triage panel.
//
// Rows are sorted and led by severity, because in a triage tool severity is the
// primary key; alphabetical order is what a generic inventory would do. Clicking a
// row expands the evidence in place (CVEs with fixed-in versions, every location
// with its detection method) so a finding can be written up without leaving here.

import { severityLabel, severityRank } from "./detect.js";
import { api, ENGINE, hasHostAccess } from "./platform.js";
import { sevOf, shortLocation, toCsv, toMarkdown, exportStamp } from "./export.js";

const $ = (id) => document.getElementById(id);
const SEV_KEYS = ["critical", "high", "medium", "low"];

let state = { rows: [], assets: [], redirects: [], origin: "", dbInfo: null, errors: [], burp: null };
let sevFilter = "";   // "" = everything; otherwise a severity key or "clean"
let tabId = null;
const open = new Set();

// ---------------------------------------------------------------- utilities
function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function ago(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return `${d} day${d === 1 ? "" : "s"} ago`;
}

function setSub(id, text, tone = "", title = "") {
  const el = $(id);
  el.textContent = text;
  el.title = title || text;
  el.className = "step-sub" + (tone ? ` is-${tone}` : "");
}

// ---------------------------------------------------------------- rendering
function renderTriage(rows) {
  // Info is its own bucket: advisories exist, so it is not "No known issue".
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, clean: 0 };
  for (const r of rows) {
    const s = sevOf(r);
    if (s && counts[s] !== undefined) counts[s]++;
    else counts.clean++;
  }
  const total = rows.length || 1;
  const bar = $("triageBar");
  const legend = $("triageLegend");

  bar.innerHTML = [...SEV_KEYS, "info", "clean"]
    .filter((k) => counts[k] > 0)
    .map((k) => `<span class="seg-${k}" style="width:${(counts[k] / total) * 100}%"></span>`)
    .join("");

  const tile = (k, label) =>
    `<button class="stat stat-${k}" data-sev="${k}" aria-pressed="${sevFilter === k}" ` +
    `title="Show only ${label}"><b>${counts[k]}</b>${label}</button>`;
  const parts = SEV_KEYS.filter((k) => counts[k] > 0).map((k) => tile(k, severityLabel(k)));
  if (counts.info) parts.push(tile("info", "Info"));
  if (counts.clean) parts.push(tile("clean", "No known issue"));
  legend.innerHTML = parts.join("") ||
    '<span class="stat stat-empty">No components identified on this page yet.</span>';
  for (const b of legend.querySelectorAll(".stat[data-sev]")) {
    b.addEventListener("click", () => {
      sevFilter = sevFilter === b.dataset.sev ? "" : b.dataset.sev;
      render();
    });
  }
  // A filter on a severity that has since disappeared would hide everything.
  if (sevFilter && !counts[sevFilter]) sevFilter = "";
  $("triage").hidden = rows.length === 0;
}

function rowMatches(r, q) {
  if (sevFilter && (sevOf(r) || "clean") !== sevFilter) return false;
  if (!q) return true;
  const hay = [r.component, r.version, ...(r.methods || []),
    ...(r.vulns || []).map((v) => `${v.cve} ${v.id} ${v.summary}`),
    ...(r.locations || []).map((l) => l.file)].join(" ").toLowerCase();
  return hay.includes(q);
}

function renderDetail(r) {
  const out = [];

  if (r.vulns && r.vulns.length) {
    out.push("<h4>Known vulnerabilities</h4>");
    for (const v of r.vulns) {
      const sev = v.severity || "";
      out.push(
        `<div class="vuln sv-${esc(sev)}">` +
        `<div class="vuln-head">` +
        `<span class="sev sev-${esc(sev || "none")}">${esc(severityLabel(sev))}</span>` +
        `<span class="vuln-id">${esc(v.cve || v.id || "no identifier")}</span>` +
        (v.source ? `<span class="vuln-src">via ${esc(v.source)}</span>` : "") +
        (v.cvss_score != null ? `<span class="vuln-src">CVSS ${esc(v.cvss_score)}</span>` : "") +
        `</div>` +
        (v.summary ? `<div class="vuln-sum">${esc(v.summary)}</div>` : "") +
        (v.below
          ? `<div class="vuln-fix">Fixed in <code>${esc(v.below)}</code></div>`
          : `<div class="vuln-fix">No fixed release published &mdash; consider replacement.</div>`) +
        `</div>`);
    }
  }

  out.push(`<h4>Evidence (${r.locations.length} location${r.locations.length === 1 ? "" : "s"})</h4>`);
  for (const loc of r.locations.slice(0, 8)) {
    out.push(
      `<div class="loc"><b>${esc(loc.file)}${loc.line > 1 ? `:${loc.line}:${loc.col}` : ""}</b>` +
      ` &mdash; ${esc(loc.method)}` +
      (loc.evidence ? `<span class="ev">${esc(loc.evidence)}</span>` : "") +
      `</div>`);
  }
  if (r.locations.length > 8) {
    out.push(`<div class="loc">… and ${r.locations.length - 8} more; export for the full list.</div>`);
  }

  out.push(
    `<div class="meta" style="margin-top:8px">` +
    `Confidence <code>${esc(r.confidence)}</code> &middot; ` +
    `detected via <code>${esc((r.methods || []).join(", "))}</code> &middot; ` +
    `found by <code>${esc((r.origins || []).join(", "))}</code>` +
    (r.version ? "" : "<br>No version string is present in the shipped build. " +
      "Normal for a production bundle that tree-shook its version registration.") +
    `</div>`);
  return out.join("");
}

function render() {
  const q = $("filter").value.trim().toLowerCase();
  const rows = state.rows
    .filter((r) => rowMatches(r, q))
    .sort((a, b) =>
      severityRank(sevOf(a)) - severityRank(sevOf(b)) ||
      a.component.toLowerCase().localeCompare(b.component.toLowerCase()));

  renderTriage(state.rows);
  $("showing").textContent = state.rows.length && rows.length !== state.rows.length
    ? `${rows.length} of ${state.rows.length}` : "";

  const list = $("list");
  if (!rows.length) {
    list.innerHTML = state.rows.length
      ? `<div class="state"><strong>Nothing matches that filter</strong>` +
        `Clear the search, or click the highlighted tile again to show everything.</div>`
      : emptyState();
    const off = $("scopeOff");
    if (off) off.addEventListener("click", () => setScopeOnly(false, true));
    return;
  }

  list.innerHTML = rows.map((r, i) => {
    const sev = sevOf(r);
    const key = `${r.component}@${r.version}`;
    const isOpen = open.has(key);
    const cves = (r.vulns || []).map((v) => v.cve).filter(Boolean);
    const cveText = cves.length
      ? cves.join(", ")
      : (r.vulns && r.vulns.length ? `${r.vulns.length} advisory` : "");
    const chips = cves.length
      ? `<span class="chip">${esc(cves[0])}</span>` +
        (cves.length > 1 ? `<span class="chip chip-more">+${cves.length - 1}</span>` : "")
      : (cveText ? `<span class="chip">${esc(cveText)}</span>` : "");
    return (
      `<div class="row${isOpen ? " is-open" : ""}" data-key="${esc(key)}">` +
      `<button class="row-head" data-idx="${i}" aria-expanded="${isOpen}">` +
      `<span class="sev sev-${esc(sev || "none")}">${sev ? esc(severityLabel(sev)) : "—"}</span>` +
      `<span class="name-cell"><span class="name" title="${esc(r.component)}">${esc(r.component)}</span>` +
      ((r.origins || []).includes("burp") ? `<span class="src" title="Also found by Burp">Burp</span>` : "") +
      `</span>` +
      `<span class="ver${r.version ? "" : " ver-none"}">${esc(r.version || "no version")}</span>` +
      `<span class="cves" title="${esc(cveText)}">${chips}</span>` +
      `<span class="conf conf-${esc(r.confidence)}" title="Confidence: ${esc(r.confidence)}">` +
      `<i></i><i></i><i></i><span class="sr">${esc(r.confidence)}</span></span>` +
      `</button>` +
      (isOpen ? `<div class="detail">${renderDetail(r)}</div>` : "") +
      `</div>`);
  }).join("");

  for (const btn of list.querySelectorAll(".row-head")) {
    btn.addEventListener("click", () => {
      const key = btn.parentElement.dataset.key;
      if (open.has(key)) open.delete(key);
      else open.add(key);
      render();
    });
  }
}

function emptyState() {
  const sc = state.scope || {};
  if (sc.on && sc.inScope === false) {
    return `<div class="state"><strong>Outside your scope</strong>` +
      `${sc.source === "burp" ? "Burp's Target › Scope" : "Your scope list"} does not include this page, ` +
      `so jsinv does not scan it or send it requests` +
      `${sc.hidden ? `. ${sc.hidden} earlier finding${sc.hidden === 1 ? " is" : "s are"} hidden, not deleted` : ""}. ` +
      `<button id="scopeOff" class="link-btn">Untick In-scope only and scan this page</button></div>`;
  }
  if (!/^https?:/.test(state.origin || "")) {
    return `<div class="state"><strong>No page to scan</strong>` +
      `Open the application you are testing, then reopen this panel.</div>`;
  }
  if (state.assets.length) {
    return `<div class="state"><strong>No components identified</strong>` +
      `${state.assets.length} files were analysed but nothing matched. ` +
      `Try Deep scan, or run the CLI with <code>--grep</code> to see what the files contain.</div>`;
  }
  return `<div class="state"><strong>Nothing scanned yet</strong>` +
    `Reload the page with this panel closed, then reopen it. ` +
    `Press Scan to force a fresh sweep.</div>`;
}

function renderStatus() {
  $("origin").textContent = state.origin || "No page";
  if (backgroundDead) {
    $("substatus").textContent = "background not responding";
    return;
  }
  const bits = [];
  bits.push(`${state.rows.length} component${state.rows.length === 1 ? "" : "s"}`);
  bits.push(`${state.assets.length} file${state.assets.length === 1 ? "" : "s"} analysed`);
  if (state.redirects.length) bits.push(`${state.redirects.length} redirect hops`);
  if (state.runtimeSeen) bits.push("runtime read ok");
  else bits.push("no runtime read yet");
  if (state.scanning > 0) bits.push("scanning…");
  // Say so rather than silently under-reporting: these are assets the extension
  // declined to request because they sit outside the page's origin.
  if (state.outOfScope > 0) bits.push(`${state.outOfScope} skipped, off-origin`);
  if (state.burp && state.burp.here) bits.push(`${state.burp.here} from Burp`);
  const sc = state.scope || {};
  if (sc.on) {
    bits.push(sc.inScope === null ? "no scope set" : sc.inScope ? "in scope" : "outside scope");
  }
  $("substatus").textContent = bits.join(" · ");
  renderSteps();
}

const DB_NAMES = { retire: "retire.js", osv: "OSV", snyk: "Snyk" };
const STALE_MS = 7 * 86400 * 1000;

function renderSteps() {
  // 1 - databases
  const info = state.dbInfo || { labels: [], counts: {}, updated: {}, job: {} };
  const job = info.job || {};
  const updated = info.updated || {};
  const errs = Object.keys(job.errors || {});
  $("updateDb").disabled = !!job.running;
  $("updateDb").parentElement.classList.toggle("is-busy", !!job.running);
  $("updateDb").title = ["Download and load the latest retire.js and OSV databases", "",
    ...info.labels.map((l) => `${DB_NAMES[l] || l}: ${info.counts[l] || 0} records` +
      (updated[l] ? `, ${updated[l].via === "download" ? "downloaded" : "loaded from file"} ` +
        ago(updated[l].updated) : ""))].join("\n");
  if (job.running) {
    setSub("dbSub", job.note || "Updating…");
  } else if (errs.length) {
    setSub("dbSub", `${errs.map((k) => DB_NAMES[k] || k).join(", ")} failed: ${job.errors[errs[0]]}`, "err");
  } else if (!info.labels.length) {
    setSub("dbSub", "None loaded · click to download", "warn");
  } else {
    const times = info.labels.map((l) => updated[l] && updated[l].updated).filter(Boolean);
    const oldest = times.length ? Math.min(...times) : 0;
    if (!oldest) setSub("dbSub", `${info.labels.map((l) => DB_NAMES[l] || l).join(" + ")} loaded`, "ok");
    else setSub("dbSub", `Updated ${ago(oldest)}`, Date.now() - oldest > STALE_MS ? "warn" : "ok");
  }

  // In-scope only, in the Scan menu: say where the scope comes from.
  const sc = state.scope || {};
  $("scopeToggle").setAttribute("aria-checked", String(!!sc.on));
  $("scopeSub").textContent = !sc.on ? "Scan and show only pages in scope"
    : sc.source === "burp" ? "On · using Burp's Target › Scope"
    : sc.source === "list" ? "On · using your list in Settings"
    : "On · no scope set: add hosts in Settings or sync Burp";

  // 2 - scan
  if (!$("rescan").disabled) {
    setSub("scanSub", state.scanning > 0 ? "Scanning…" : `${state.assets.length} files analysed`);
  }
  $("rescan").parentElement.classList.toggle("is-busy", state.scanning > 0 || $("rescan").disabled);

  // 3 - Burp
  const b = state.burp || {};
  if (!b.paired || !b.enabled) {
    setSub("burpSub", b.total ? `Paused · ${b.total} kept` : "Not connected · click to set up");
  } else if (b.error) {
    setSub("burpSub", `Offline · ${b.total || 0} kept`, "err", b.error);
  } else if (b.lastOk) {
    setSub("burpSub", `Synced ${ago(b.lastOk)}`, "ok", `Synced ${ago(b.lastOk)} · ${b.here || 0} finding(s) for this host · ${b.total} kept in all`);
  } else {
    setSub("burpSub", "Waiting for first sync");
  }
  $("burpClearSub").textContent = b.total
    ? `Removes ${b.total} kept finding${b.total === 1 ? "" : "s"} from every host`
    : "Nothing kept yet";
}

// ---------------------------------------------------------------- exports
/** Save a report. The background page makes the blob URL where it can (Firefox):
 *  a blob URL made here dies with the popup, and Firefox closes the popup when
 *  the save dialog opens. A Chromium service worker cannot make blob URLs, but
 *  there the popup stays open, so the popup does it. */
async function download(name, text, mime) {
  try {
    const resp = await api.runtime.sendMessage({ type: "download", name, text, mime });
    if (resp && resp.ok) return;
    if (resp && resp.error) throw new Error(resp.error);
  } catch (exc) {
    if (!/blob/i.test(String(exc && exc.message))) console.warn("jsinv: background download", exc);
  }
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  api.downloads.download({ url, filename: name, saveAs: true }, () => {
    if (api.runtime.lastError) console.warn("jsinv: download", api.runtime.lastError.message);
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  });
}

const stamp = () => exportStamp(state.origin);

function exportJson() {
  download(`${stamp()}.json`, JSON.stringify({
    tool: "jsinv-chromium", generated: new Date().toISOString(),
    target: state.origin, files_analysed: state.assets.length,
    components: state.rows, redirect_chains: state.redirects,
    files: state.assets,
  }, null, 2), "application/json");
}

function exportCsv() {
  download(`${stamp()}.csv`, toCsv(state.rows), "text/csv;charset=utf-8");
}

function exportMd() {
  download(`${stamp()}.md`, toMarkdown(state), "text/markdown;charset=utf-8");
}

/** The shape jsinv.py --browser-json consumes, so the CLI can pick up where this left off. */
function exportCli() {
  const components = state.rows.map((r) => ({
    name: r.component, version: r.version,
    source: (r.methods || []).join("+") || "extension",
  }));
  download(`${stamp()}-collected.json`, JSON.stringify({
    url: state.origin, collected: new Date().toISOString(),
    components, scripts: state.assets.map((a) => a.url),
    notes: [`exported from the jsinv Chromium extension; ${state.assets.length} files analysed`],
  }, null, 2), "application/json");
}

// ---------------------------------------------------------------- wiring
let backgroundDead = false;

// ---------------------------------------------------------------- menus
function closeMenus(except) {
  for (const m of document.querySelectorAll(".menu")) {
    if (m === except) continue;
    m.hidden = true;
    const t = document.querySelector(`[data-menu="${m.id}"]`);
    if (t) t.setAttribute("aria-expanded", "false");
  }
  disarmClear();
}

for (const trigger of document.querySelectorAll("[data-menu]")) {
  trigger.addEventListener("click", (e) => {
    e.stopPropagation();
    const menu = $(trigger.dataset.menu);
    closeMenus(menu);
    menu.hidden = !menu.hidden;
    trigger.setAttribute("aria-expanded", String(!menu.hidden));
    if (!menu.hidden) menu.querySelector("button").focus();
  });
}
document.addEventListener("click", (e) => { if (!e.target.closest(".menu")) closeMenus(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenus(); });

async function refresh() {
  let resp;
  try {
    resp = await api.runtime.sendMessage({ type: "getInventory", tabId });
  } catch (e) {
    resp = null;
  }
  if (!resp || !resp.ok) {
    // An extension background that never started answers nothing. On Firefox the
    // usual cause is the manifest declaring a service worker instead of an event
    // page; on either engine it can be a syntax error in a module it imports.
    backgroundDead = true;
    renderStatus();
    $("triage").hidden = true;
    $("list").innerHTML =
      '<div class="state"><strong>The extension background is not responding</strong>' +
      'Nothing can be scanned until it starts. Open the browser\'s extension ' +
      'console and look for a load error, then reload the extension. ' +
      (ENGINE === "firefox"
        ? 'In Firefox: about:debugging &rarr; This Firefox &rarr; Inspect.'
        : 'In Chromium: chrome://extensions &rarr; Service worker.') +
      '</div>';
    return;
  }
  backgroundDead = false;
  state = { ...state, ...resp };
  renderStatus();
  render();
  void maybeWarnHostAccess();
}

let hostWarned = false;

/**
 * Firefox treats Manifest V3 host permissions as opt-in, so the add-on can be
 * installed and still be unable to fetch page assets. Without this the panel just
 * looks like it found nothing.
 */
async function maybeWarnHostAccess() {
  if (hostWarned || state.assets.length) return;
  const ok = await hasHostAccess();
  if (ok) return;
  hostWarned = true;
  const bar = document.createElement("div");
  bar.className = "state";
  bar.innerHTML =
    "<strong>Host access has not been granted</strong>" +
    "This browser treats site access as opt-in, so page assets cannot be " +
    "fetched. Open Settings and press Grant site access.";
  $("list").prepend(bar);
}

async function init() {
  let [tab] = await api.tabs.query({ active: true, currentWindow: true });
  // When popup.html is opened directly as a tab (debugging, or a pinned panel) the
  // active tab is this page, so fall back to the most recent http(s) tab.
  if (!tab || !/^https?:/.test(tab.url || "")) {
    const all = await api.tabs.query({});
    const http = all.filter((t) => /^https?:/.test(t.url || ""));
    if (http.length) tab = http.find((t) => t.active) || http[http.length - 1];
  }
  tabId = tab && tab.id;
  state.origin = tab && tab.url && /^https?:/.test(tab.url) ? new URL(tab.url).origin : "";
  if (tabId == null) {
    $("list").innerHTML = emptyState();
    return;
  }
  await refresh();
  follow();
  // Pull from Burp on open, so what Burp found since the last minute shows now.
  if (state.burp && state.burp.enabled && state.burp.paired) {
    await api.runtime.sendMessage({ type: "burpSync" }).catch(() => null);
    await refresh();
  }
}

/** Keep refreshing while the background is busy scanning or updating databases. */
let following = false;
async function follow() {
  if (following) return;
  following = true;
  const until = Date.now() + 10 * 60_000;
  try {
    do {
      await new Promise((r) => setTimeout(r, 900));
      await refresh();
    } while (Date.now() < until &&
      (state.scanning > 0 || (state.dbInfo && state.dbInfo.job && state.dbInfo.job.running)));
  } finally {
    following = false;
  }
}

$("filter").addEventListener("input", render);

// 1 - databases: one click downloads and loads both free sources.
$("updateDb").addEventListener("click", async () => {
  const resp = await api.runtime.sendMessage({ type: "updateDbs", kinds: ["retire", "osv"] });
  if (resp && resp.ok) state.dbInfo = resp.dbInfo;
  renderSteps();
  follow();
});

// 2 - scan
$("rescan").addEventListener("click", async () => {
  $("rescan").disabled = true;
  setSub("scanSub", "Rescanning…");
  renderSteps();
  await api.runtime.sendMessage({ type: "rescan", tabId });
  setTimeout(async () => {
    $("rescan").disabled = false;
    await refresh();
    follow();
  }, 1800);
});

/** Turn In-scope only on or off; with rescan, sweep the page it now allows. */
async function setScopeOnly(on, rescan = false) {
  closeMenus();
  await api.runtime.sendMessage({ type: "setSettings", settings: { scopeOnly: on } });
  if (rescan) await api.runtime.sendMessage({ type: "rescan", tabId });
  await refresh();
  if (rescan) follow();
}

$("scopeToggle").addEventListener("click", () => setScopeOnly(!(state.scope && state.scope.on)));

$("deep").addEventListener("click", async () => {
  closeMenus();
  $("rescan").disabled = true;
  setSub("scanSub", "Deep scanning…");
  renderSteps();
  await api.runtime.sendMessage({ type: "deepScan", tabId });
  $("rescan").disabled = false;
  await refresh();
});

// 3 - Burp
const openBurpSettings = () => {
  api.runtime.openOptionsPage();
  window.close();
};

async function burpSyncNow() {
  closeMenus();
  const b = state.burp || {};
  if (!b.paired || !b.enabled) return openBurpSettings();
  setSub("burpSub", "Syncing…");
  $("burpBtn").parentElement.classList.add("is-busy");
  await api.runtime.sendMessage({ type: "burpSync" });
  $("burpBtn").parentElement.classList.remove("is-busy");
  await refresh();
}

$("burpBtn").addEventListener("click", burpSyncNow);
$("burpSyncNow").addEventListener("click", burpSyncNow);
$("burpSettings").addEventListener("click", openBurpSettings);

// Clearing deletes what was kept on purpose, so it takes a second click.
let clearArmed = false;
function disarmClear() {
  clearArmed = false;
  $("burpClear").classList.remove("is-armed");
  $("burpClear").querySelector("b").textContent = "Clear Burp findings";
}
$("burpClear").addEventListener("click", async (e) => {
  e.stopPropagation();
  if (!clearArmed) {
    clearArmed = true;
    $("burpClear").classList.add("is-armed");
    $("burpClear").querySelector("b").textContent = "Click again to clear";
    return;
  }
  await api.runtime.sendMessage({ type: "clearBurp" });
  closeMenus();
  await refresh();
});

// 4 - export
for (const [id, fn] of [["exportJson", exportJson], ["exportCsv", exportCsv],
  ["exportMd", exportMd], ["exportCli", exportCli]]) {
  $(id).addEventListener("click", () => {
    closeMenus();
    fn();
  });
}

$("options").addEventListener("click", () => api.runtime.openOptionsPage());

init();
