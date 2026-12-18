// options.js - vulnerability databases, scanning settings, and the self-test.

import { CORE_VERSION, SIGNATURES, MARKERS, PRESENCE } from "./rules.js";
import { runSelftest } from "./selftest.js";
import { readZipJson } from "./zip.js";
import { OsvDB } from "./vulndb.js";
import { api, ENGINE, hasHostAccess, requestHostAccess } from "./platform.js";

const $ = (id) => document.getElementById(id);

function say(el, text, isError = false) {
  el.textContent = text;
  el.classList.toggle("is-error", isError);
}

function ago(ms) {
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 45) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  const d = Math.round(s / 86400);
  return `${d} day${d === 1 ? "" : "s"} ago`;
}

function renderDbState(info) {
  const updated = info.updated || {};
  const job = info.job || {};
  for (const kind of ["retire", "osv", "snyk"]) {
    const box = $(`db-${kind}`);
    if (!box) continue;
    const loaded = info.labels.includes(kind);
    box.classList.toggle("is-loaded", loaded);
    const when = updated[kind] ? ` · updated ${ago(updated[kind].updated)}` : "";
    box.querySelector(".db-state").textContent = job.running && job.kind === kind
      ? (job.note || "Updating…")
      : loaded ? `Loaded · ${(info.counts[kind] || 0).toLocaleString("en")} records${when}` : "Not loaded";
    const btn = box.querySelector("button.update");
    if (btn) btn.disabled = !!job.running;
  }
}

async function refreshDbState() {
  const resp = await api.runtime.sendMessage({ type: "dbInfo" });
  if (resp && resp.ok) renderDbState(resp.dbInfo);
}

function progressBar(show) {
  let el = document.getElementById("dbprogress");
  if (!el) {
    el = document.createElement("div");
    el.id = "dbprogress";
    el.className = "progress";
    el.append(document.createElement("span"));
    $("dbmsg").parentNode.insertBefore(el, $("dbmsg"));
  }
  el.style.display = show ? "block" : "none";
  return el.firstElementChild;
}

/** Collect OSV advisories from a .zip, a picked folder, or individual files. */
async function readOsv(files, mode, onNote) {
  const records = [];
  let seenFiles = 0, skipped = 0;
  const push = (data) => {
    const list = Array.isArray(data) ? data
      : (data && Array.isArray(data.vulns) ? data.vulns : [data]);
    for (const rec of list) {
      // Prune on the way in: the published records carry long markdown and other
      // ecosystems, which would bloat storage and slow every worker wake-up.
      const compact = OsvDB.compact(rec);
      if (compact) records.push(compact);
    }
  };

  if (mode === "zip") {
    for await (const rec of readZipJson(files[0], (n) => onNote(`Reading archive… ${n} advisories`))) {
      seenFiles++;
      push(rec);
    }
    return { payload: records, note: `${seenFiles} advisories in ${files[0].name}` };
  }

  const json = files.filter((f) => f.name.toLowerCase().endsWith(".json"));
  const total = json.length || files.length;
  for (const file of json.length ? json : files) {
    seenFiles++;
    if (seenFiles % 200 === 0) onNote(`Reading… ${seenFiles} / ${total} files`, seenFiles / total);
    try {
      push(JSON.parse(await file.text()));
    } catch {
      skipped++;
    }
  }
  return {
    payload: records,
    note: `${seenFiles} file(s)` + (skipped ? `, ${skipped} unreadable` : ""),
  };
}

for (const input of document.querySelectorAll('input[type="file"]')) {
  input.addEventListener("change", async () => {
    const kind = input.dataset.kind;
    const mode = input.dataset.mode || "files";
    const files = [...input.files];
    if (!files.length) return;

    const bar = progressBar(true);
    const note = (text, frac) => {
      say($("dbmsg"), text);
      if (frac != null) bar.style.width = `${Math.min(100, frac * 100)}%`;
    };
    note(mode === "zip" ? `Opening ${files[0].name}…` : `Reading ${files.length} file(s)…`, 0.05);

    try {
      let payload, detail;
      if (kind === "osv") {
        const r = await readOsv(files, mode, note);
        payload = r.payload;
        detail = r.note;
        if (!payload.length) {
          progressBar(false);
          return say($("dbmsg"),
            `No npm advisories found in ${detail}. OSV publishes one archive per ` +
            `ecosystem — make sure this is the npm one.`, true);
        }
      } else {
        payload = JSON.parse(await files[0].text());
        detail = files[0].name;
      }
      note("Storing and re-scoring…", 0.9);
      const resp = await api.runtime.sendMessage({ type: "loadDb", kind, payload });
      progressBar(false);
      if (resp && resp.ok) {
        renderDbState(resp.dbInfo);
        const count = resp.dbInfo.counts[kind] || 0;
        say($("dbmsg"), count
          ? `${kind} loaded: ${count} package records from ${detail}. ` +
            `Everything already collected has been re-scored.`
          : `${kind} parsed but held no usable npm records — check this is the right export.`,
          !count);
      } else {
        say($("dbmsg"), `Could not store ${kind}: ${(resp && resp.error) || "unknown error"}`, true);
      }
    } catch (e) {
      progressBar(false);
      say($("dbmsg"), `Could not read ${kind}: ${e.message}`, true);
    }
    input.value = "";
  });
}

for (const btn of document.querySelectorAll("button.clear")) {
  btn.addEventListener("click", async () => {
    const kind = btn.dataset.kind;
    const resp = await api.runtime.sendMessage({ type: "clearDb", kind });
    if (resp && resp.ok) {
      renderDbState(resp.dbInfo);
      say($("dbmsg"), `${kind} removed.`);
    }
  });
}

// ---------------------------------------------------------------- settings
const BOOLS = ["autoScan", "fetchMaps", "probeManifests", "sameOriginOnly", "autoDb", "scopeOnly"];

async function loadSettings() {
  const resp = await api.runtime.sendMessage({ type: "getSettings" });
  if (!resp || !resp.ok) return;
  for (const k of BOOLS) $(k).checked = !!resp.settings[k];
  $("scanLimit").value = resp.settings.scanLimit;
  $("allowHosts").value = resp.settings.allowHosts || "";
  $("scopeHosts").value = resp.settings.scopeHosts || "";
}

async function saveSettings() {
  const settings = {};
  for (const k of BOOLS) settings[k] = $(k).checked;
  const n = parseInt($("scanLimit").value, 10);
  if (!Number.isNaN(n) && n >= 100_000) settings.scanLimit = n;
  settings.allowHosts = $("allowHosts").value.trim();
  settings.scopeHosts = $("scopeHosts").value.trim();
  const resp = await api.runtime.sendMessage({ type: "setSettings", settings });
  say($("setmsg"), resp && resp.ok ? "Saved." : "Could not save.", !(resp && resp.ok));
  setTimeout(() => say($("setmsg"), ""), 2500);
}

for (const k of BOOLS) $(k).addEventListener("change", saveSettings);
$("scanLimit").addEventListener("change", saveSettings);
$("allowHosts").addEventListener("change", saveSettings);
$("scopeHosts").addEventListener("change", saveSettings);

// ---------------------------------------------------------------- engine
// Firefox MV3 host permissions are opt-in and must be requested from a click.
const grantBtn = $("grant");
if (grantBtn) {
  (async () => {
    const ok = await hasHostAccess();
    grantBtn.hidden = ok;
    if (!ok) say($("setmsg"), "Site access has not been granted yet.", true);
  })();
  grantBtn.addEventListener("click", async () => {
    const ok = await requestHostAccess();
    grantBtn.hidden = ok;
    say($("setmsg"), ok
      ? "Site access granted. Reload the target page and scan again."
      : "Site access was declined; the extension cannot fetch page assets.", !ok);
  });
}

$("engine").textContent =
  `core ${CORE_VERSION} · ${SIGNATURES.length} signatures · ${MARKERS.length} markers · ` +
  `${PRESENCE.length} presence rules`;

$("selftest").addEventListener("click", () => {
  const { passed, failed, lines } = runSelftest();
  const out = $("selftestOut");
  out.hidden = false;
  out.textContent = lines.join("\n") + "\n\n" + (failed
    ? `${failed} REGRESSIONS — detection no longer matches the Python engine.`
    : `All ${passed} checks pass. Detection matches jsinv.py --selftest exactly.`);
});

// Diagnostics: says plainly why a scan produced nothing, rather than leaving you
// to guess. Mirrors the Burp extension's Diagnostics button.
$("diag").addEventListener("click", async () => {
  const out = $("selftestOut");
  out.hidden = false;
  out.textContent = "Collecting…";
  const dbg = await api.runtime.sendMessage({ type: "getDebug" });
  const settings = (await api.runtime.sendMessage({ type: "getSettings" })).settings;
  const info = (await api.runtime.sendMessage({ type: "dbInfo" })).dbInfo;
  const host = await hasHostAccess();
  const lines = ["--- diagnostics ---",
    `browser           : ${ENGINE}`,
    `host access       : ${host ? "granted" : "NOT GRANTED - page assets cannot be fetched"}`,
    `engine            : core ${CORE_VERSION}, ${SIGNATURES.length} signatures, ${MARKERS.length} markers`,
    `databases         : ${info.labels.length
      ? info.labels.map((l) => `${l} (${info.counts[l]})`).join(", ")
      : "NONE LOADED - no severities will be shown"}`,
    `auto scan         : ${settings.autoScan ? "on" : "OFF - only Rescan will scan"}`,
    `fetch sourcemaps  : ${settings.fetchMaps ? "on" : "off"}`,
    `probe manifests   : ${settings.probeManifests ? "on" : "off"}`,
    `own requests      : ${settings.sameOriginOnly
      ? `page origin only${settings.allowHosts ? ` + ${settings.allowHosts}` : ""}`
      : "ANY host - off-scope requests possible"}`,
    `tabs tracked      : ${dbg.states.length}`, ""];
  for (const st of dbg.states) {
    lines.push(`tab ${st.id}  ${st.origin || "(no origin)"}`);
    lines.push(`   findings=${st.findings} assets=${st.assets} urls seen=${st.seen} ` +
               `redirects=${st.redirects}`);
    for (const nav of st.navigations || []) lines.push(`   nav: ${nav}`);
    if (!st.findings && st.assets) {
      lines.push("   => files were analysed but nothing matched. Run the CLI with --grep " +
                 "to see what they actually contain.");
    }
    if (!st.assets) {
      lines.push("   => nothing analysed. Reload the page, or press Scan in the panel.");
    }
  }
  if (!dbg.states.length) {
    lines.push("No tab has been scanned yet. Open the target, reload it, then come back.");
  }
  lines.push("", "--- recent network events seen by the extension ---");
  lines.push(...(dbg.wrLog || []).slice(-25));
  out.textContent = lines.join("\n");
});

// ---------------------------------------------------------------- one-click update
for (const btn of document.querySelectorAll("button.update")) {
  btn.addEventListener("click", async () => {
    const kind = btn.dataset.kind;
    let resp = await api.runtime.sendMessage({ type: "updateDbs", kinds: [kind] });
    say($("dbmsg"), `Downloading ${kind === "osv" ? "OSV" : "retire.js"} from its publisher…`);
    // The download runs in the background; follow it here until it finishes.
    do {
      renderDbState(resp.dbInfo);
      await new Promise((r) => setTimeout(r, 1000));
      resp = await api.runtime.sendMessage({ type: "dbInfo" });
    } while (resp && resp.ok && resp.dbInfo.job && resp.dbInfo.job.running);
    renderDbState(resp.dbInfo);
    const err = resp.dbInfo.job && resp.dbInfo.job.errors && resp.dbInfo.job.errors[kind];
    say($("dbmsg"), err
      ? `Update failed: ${err}. Offline? Download the file with the command above and load it by hand.`
      : `${kind === "osv" ? "OSV" : "retire.js"} is up to date: ${resp.dbInfo.counts[kind] || 0} records. ` +
        `Everything already collected has been re-scored.`, !!err);
  });
}

// ---------------------------------------------------------------- Burp
function renderBurp(b, pairingValid) {
  const el = $("burpStatus");
  el.closest("section").classList.toggle("is-linked", !!(b.enabled && b.lastOk && !b.error));
  el.textContent = !pairingValid ? "Not connected"
    : !b.enabled ? `Paused · ${b.total} kept`
    : b.error ? b.error
    : b.lastOk ? `Synced ${ago(b.lastOk)} · ${b.total} kept`
    : "Waiting for first sync";
  el.classList.toggle("is-error", !!(b.enabled && b.error));
}

async function loadBurp() {
  const resp = await api.runtime.sendMessage({ type: "getSettings" });
  if (!resp || !resp.ok) return;
  $("burpPairing").value = resp.settings.burpPairing || "";
  $("burpSync").checked = !!resp.settings.burpSync;
  renderBurp(resp.burp, resp.pairingValid);
}

async function saveBurp() {
  const code = $("burpPairing").value.trim();
  const valid = /^http:\/\/(127\.0\.0\.1|localhost):\d{2,5}\/?#[0-9a-f]{16,128}$/i.test(code);
  if (code && !valid) {
    say($("burpmsg"), "That is not a pairing code. In Burp: Tools › Copy browser pairing code.", true);
    return;
  }
  // Pasting a valid code is the intent to connect; switch sync on with it.
  if (valid && document.activeElement === $("burpPairing")) $("burpSync").checked = true;
  say($("burpmsg"), "Connecting…");
  const resp = await api.runtime.sendMessage({ type: "setSettings",
    settings: { burpPairing: code, burpSync: $("burpSync").checked && valid } });
  if (resp && resp.ok) {
    $("burpSync").checked = resp.settings.burpSync;
    renderBurp(resp.burp, valid);
    say($("burpmsg"), !resp.settings.burpSync ? "Sync is off. Kept findings stay until you clear them."
      : resp.burp.error ? "" : `Connected. ${resp.burp.total} Burp finding(s) kept.`);
  }
}

$("burpPairing").addEventListener("change", saveBurp);
$("burpSync").addEventListener("change", saveBurp);
$("burpNow").addEventListener("click", async () => {
  say($("burpmsg"), "Syncing…");
  const resp = await api.runtime.sendMessage({ type: "burpSync" });
  const st = await api.runtime.sendMessage({ type: "getSettings" });
  renderBurp(resp.burp, st.pairingValid);
  say($("burpmsg"), resp.burp.error ? "" : `${resp.burp.total} Burp finding(s) kept.`);
});

let clearArmed = false;
$("burpClearAll").addEventListener("click", async () => {
  if (!clearArmed) {
    clearArmed = true;
    $("burpClearAll").textContent = "Click again to clear";
    setTimeout(() => {
      clearArmed = false;
      $("burpClearAll").textContent = "Clear Burp findings";
    }, 4000);
    return;
  }
  const resp = await api.runtime.sendMessage({ type: "clearBurp" });
  const st = await api.runtime.sendMessage({ type: "getSettings" });
  renderBurp(resp.burp, st.pairingValid);
  say($("burpmsg"), "Burp findings cleared.");
});

refreshDbState();
// Downloads (the automatic one at browser start too) run in the background: keep the status current.
setInterval(refreshDbState, 2000);
loadSettings();
loadBurp();
