// tests/e2e.mjs - loads the built extension in real Chromium and asserts the
// inventory it produces for a fixture app.
//
// This is the test that caught every serious bug in the extension: tab state
// wiped on navigation, a WebGL enum reported as a library version, a bogus
// self-redirect, and the MV3 cold start that lost the first page of a redirect
// chain. None of those were visible by reading the code.
//
//   node tests/e2e.mjs
//   JSINV_EXT=dist/jsinv-firefox-classic node tests/e2e.mjs
//
// Needs: npm i -D playwright && npx playwright install chromium
// Extensions only load in headed Chromium, so on a headless box run it under
// xvfb-run; check.sh does that for you.

import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const require_ = createRequire(import.meta.url);
let chromium = null;
for (const id of ["playwright",
                  `${process.env.HOME}/.npm-global/lib/node_modules/playwright`]) {
  try {
    ({ chromium } = require_(id));
    break;
  } catch { /* try the next location */ }
}
if (!chromium) {
  console.error("playwright not found.\n  npm i -D playwright && npx playwright install chromium");
  process.exit(2);
}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..");
const EXT = process.env.JSINV_EXT || path.join(REPO, "dist", "jsinv-chromium");
const PORT = Number(process.env.JSINV_PORT || 8841);
const OFFSITE_PORT = PORT + 1;

if (!fs.existsSync(path.join(EXT, "manifest.json"))) {
  console.error(`no extension at ${EXT}\n  run: python3 build_ext.py`);
  process.exit(2);
}

// --------------------------------------------------------------- fixture
// Written fresh each run so the test is self-contained. Every file exists to
// exercise one detection path a real target would exercise.
function buildFixture() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "jsinv-fixture-"));
  const w = (rel, body) => {
    const p = path.join(root, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  };

  w("index.html",
    '<!doctype html><html><head>' +
    '<meta name="generator" content="Drupal 9.5.11">' +
    '<script src="/static/js/legacy.js"></script>' +
    '<script src="/static/js/main.4a8f2c1b.js"></script>' +
    '<script src="/static/js/runtime.8f21.js"></script>' +
    '<script>/*! Bootstrap v4.3.1 */</script>' +
    '</head><body ng-version="15.2.9"><h1>Fixture</h1>' +
    '<script>' +
    // runtime-only values: these exist in no file, which is the whole point
    'window.litHtmlVersions=["2.8.0"];' +
    'window.Hammer={VERSION:"2.0.8"};' +
    // TinyMCE 4 exposes window.tinyMCE (capital MCE); jsinvTestLib is known only to the
    // retire.js database below, read as a property path
    'window.tinyMCE={majorVersion:"4",minorVersion:"0.20"};' +
    'window.jsinvTestLib={VERSION:"1.2.3"};' +
    'window.jQuery={fn:{jquery:"1.12.4"}};' +
    'window.moment={version:"2.24.0"};' +
    // a state-changing POST: the extension must not replay it as a GET
    'fetch("/api/cart.json",{method:"POST",body:"{}"});' +
    '</script></body></html>');

  w("static/js/legacy.js",
    "/*! jQuery v1.12.4 | (c) jQuery Foundation */\n" +
    "/*! Hammer.JS - v2.0.8 - 2016-04-23 */\n" +
    "/*! DOMPurify 1.0.8 */\n");

  w("static/js/main.4a8f2c1b.js",
    'CKEDITOR.version="4.5.11";\n' +
    'var hooks={};hooks.version="2.24.0";\n' +
    // production Lit: the brands survive, the version string was tree-shaken
    "const h=(t,i)=>({_$litType$:1,strings:t});r._$litElement$=!0;\n" +
    "//# sourceMappingURL=main.4a8f2c1b.js.map\n");

  w("static/js/main.4a8f2c1b.js.map", JSON.stringify({
    version: 3,
    sources: [
      "webpack:///./node_modules/lodash/lodash.js",
      "webpack:///./node_modules/@acme/billing-sdk/dist/index.js",
    ],
    sourcesContent: [
      "/** @license Lodash 4.17.15 */",
      '{"version":"2.1.0","name":"@acme/billing-sdk"}',
    ],
    mappings: "",
  }));

  w("static/js/runtime.8f21.js",
    '__webpack_require__.p="/static/";var e={9:"admin"},t={9:"deadbeef"};');
  // an admin-only chunk nothing on the page links to
  w("static/js/admin.deadbeef.chunk.js", "/*! Select2 4.0.3 */\n");
  w("sw.js", 'self.__precacheManifest=[{"url":"/static/js/admin.deadbeef.chunk.js"},{"url":"/go/vendor.js"},{"url":"/moved/old.js"}];');
  // a moved asset: an in-scope 302 to the same origin must still be scanned
  w("static/js/new-home.js", "/*! Chart.js v2.9.3 */\n");

  return root;
}

const ROOT = buildFixture();
const MIME = {
  ".html": "text/html", ".js": "application/javascript",
  ".json": "application/json", ".map": "application/json",
};

// A redirect chain in front of the app: 302 -> 302 -> an interstitial that
// meta-refreshes. The interstitial carries its own library, which is the thing
// a scanner must not lose.
let cartGets = 0;
const server = http.createServer((req, res) => {
  const url = req.url.split("?")[0];
  if (url === "/api/cart.json") {
    if (req.method === "GET") cartGets++;
    res.writeHead(200, { "Content-Type": "application/json" });
    return res.end("{}");
  }
  // An in-scope manifest entry that 302s off-origin: the scope check sees only this URL.
  if (url === "/go/vendor.js") {
    res.writeHead(302, { Location: `http://127.0.0.1:${OFFSITE_PORT}/vendor.js` });
    return res.end();
  }
  if (url === "/moved/old.js") {
    res.writeHead(302, { Location: "/static/js/new-home.js" });
    return res.end();
  }
  if (url === "/") {
    res.writeHead(302, { Location: "/sso/authorize" });
    return res.end();
  }
  if (url === "/sso/authorize") {
    res.writeHead(302, { Location: "/sso/consent" });
    return res.end();
  }
  if (url === "/sso/consent") {
    res.writeHead(200, { "Content-Type": "text/html" });
    // The second location assignment points at ANOTHER origin. A page must not
    // be able to send an authenticated scanner off-scope, so the extension has
    // to fingerprint this interstitial and still never request offsiteHits.
    return res.end('<html><head><meta http-equiv="refresh" content="0; url=/app/">' +
      `<script>if(0){location.href="http://127.0.0.1:${OFFSITE_PORT}/offsite.js"}</script>` +
      "<script>/*! jQuery Migrate v3.0.1 */</script></head><body>Redirecting</body></html>");
  }
  const file = url === "/app/" ? "/index.html" : url;
  const p = path.join(ROOT, file);
  if (!fs.existsSync(p) || fs.statSync(p).isDirectory()) {
    res.writeHead(404, { "Content-Type": "text/plain" });
    return res.end("not found");
  }
  res.writeHead(200, {
    "Content-Type": MIME[path.extname(p)] || "text/plain",
    Server: "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3",
  });
  res.end(fs.readFileSync(p));
});

// A different origin that the fixture page points at but the browser never
// loads. Anything arriving here came from the extension deciding to go there.
let offsiteHits = 0;
const offsite = http.createServer((req, res) => {
  offsiteHits++;
  res.writeHead(200, { "Content-Type": "application/javascript" });
  res.end('/*! Backbone.js 1.1.0 */ Backbone.VERSION="1.1.0";');
});

await new Promise((r) => server.listen(PORT, r));
await new Promise((r) => offsite.listen(OFFSITE_PORT, r));
console.log(`fixture on http://127.0.0.1:${PORT}   extension: ${EXT}`);

const profile = fs.mkdtempSync(path.join(os.tmpdir(), "jsinv-profile-"));
const ctx = await chromium.launchPersistentContext(profile, {
  headless: false, // extensions do not load in headless Chromium
  args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`,
         "--no-sandbox", "--disable-gpu",
         // Through a proxy Chrome resolves nothing itself, and the block below is skipped.
         "--no-proxy-server",
         // A fresh profile has no databases, so the extension starts downloading
         // the real ones; blocked here so only the fixtures below decide severity.
         "--host-resolver-rules=MAP raw.githubusercontent.com ~NOTFOUND, " +
           "MAP osv-vulnerabilities.storage.googleapis.com ~NOTFOUND"],
});

let sw = ctx.serviceWorkers()[0];
if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 20000 });
const extId = new URL(sw.url()).host;

// The popup is the only context a test can drive that has extension API access;
// a service worker cannot message its own listener.
const probe = await ctx.newPage();
await probe.goto(`chrome-extension://${extId}/popup.html`);
// A page loaded before the background has registered its listeners is missed
// (no redirect chain, a stale SSO page): wait until it answers.
for (let i = 0; ; i++) {
  const info = await probe.evaluate(() =>
    chrome.runtime.sendMessage({ type: "dbInfo" }).catch(() => null));
  if (info) break;
  if (i > 50) throw new Error("extension background never answered");
  await probe.waitForTimeout(200);
}

const page = await ctx.newPage();
await page.goto(`http://127.0.0.1:${PORT}/`, { waitUntil: "networkidle" });
await page.waitForTimeout(3000);

const tab = await probe.evaluate(async () => {
  const t = (await chrome.tabs.query({})).find((x) => x.url && x.url.includes("127.0.0.1"));
  return t ? t.id : null;
});
if (tab == null) throw new Error("could not find the fixture tab");

// Wait for analysis to settle, exactly as the popup does.
let inv = null;
for (let i = 0; i < 30; i++) {
  inv = await probe.evaluate(async (id) =>
    await chrome.runtime.sendMessage({ type: "getInventory", tabId: id }), tab);
  if (!inv || !inv.ok) throw new Error("getInventory failed: " + JSON.stringify(inv));
  if (!inv.scanning) break;
  await probe.waitForTimeout(500);
}
await probe.waitForTimeout(800);
inv = await probe.evaluate(async (id) =>
  await chrome.runtime.sendMessage({ type: "getInventory", tabId: id }), tab);

const pad = (s, n) => String(s).padEnd(n);
console.log(`\n${inv.rows.length} components, ${inv.assets.length} files, ` +
  `${inv.redirects.length} redirect hops, runtime=${inv.runtimeSeen}`);
for (const r of inv.rows) {
  console.log(`  ${pad(r.max_severity || "-", 9)} ${pad(r.component, 24)} ` +
    `${pad(r.version || "-", 10)} ${(r.methods || []).join(",")}`);
}

let failed = 0;
const check = (label, fn) => {
  let ok = false;
  try { ok = !!fn(); } catch { ok = false; }
  if (!ok) failed++;
  console.log(`  ${ok ? "ok  " : "FAIL"}  ${label}`);
};
const by = (n) => inv.rows.find((r) => r.component === n);

console.log("\nassertions");
check("lit-html version from the runtime registry", () => by("lit-html")?.version === "2.8.0");
check("Hammer.js from a runtime global", () => by("Hammer.js")?.version === "2.0.8");
check("jQuery from a runtime global", () => by("jQuery")?.version === "1.12.4");
check("CKEditor from a static scan", () => by("CKEditor")?.version === "4.5.11");
check("DOMPurify from a license banner", () => by("DOMPurify")?.version === "1.0.8");
check("Angular from ng-version", () => by("Angular")?.version === "15.2.9");
check("Drupal from the generator meta tag", () => by("Drupal")?.version === "9.5.11");
check("lit-element identified with no version (production build)", () => !!by("lit-element"));
check("Lodash out of the sourcemap", () => by("Lodash")?.version === "4.17.15");
check("internal SDK from an embedded package.json",
  () => by("@acme/billing-sdk")?.version === "2.1.0");
check("admin-only chunk reached via the sw.js precache list",
  () => by("Select2")?.version === "4.0.3");
check("library on the SSO interstitial", () => !!by("jQuery Migrate"));
// The interstitial names an off-origin script. Following it would hand the
// target control of where an authenticated scanner goes, so neither the
// request nor the component may appear.
check("off-origin redirect target not requested", () => offsiteHits === 0);
check("off-origin library not in the inventory", () => !by("Backbone.js"));
check("a same-origin redirect from a discovered URL is still followed", () => by("Chart.js")?.version === "2.9.3");
check("the page's POST is not replayed as a GET", () => cartGets === 0);
check("redirect chain recorded", () => inv.redirects.length >= 1);
check("runtime collector ran", () => inv.runtimeSeen === true);
check("no browser built-in reported as a component",
  () => !inv.rows.some((r) => /RenderingContext|HTMLElement/.test(r.component)));
check("no self-redirect recorded", () => !inv.redirects.some((r) => r.from === r.to));

// --- severity, once databases are loaded --------------------------------
const osv = [{
  id: "GHSA-test-lodash", aliases: ["CVE-2021-23337"],
  summary: "Command injection in lodash",
  database_specific: { severity: "CRITICAL" },
  affected: [{ package: { name: "lodash", ecosystem: "npm" },
    ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
}, {
  id: "GHSA-test-jquery", aliases: ["CVE-2020-11023"],
  summary: "jQuery XSS via option elements",
  database_specific: { severity: "MODERATE" },
  affected: [{ package: { name: "jquery", ecosystem: "npm" },
    ranges: [{ type: "SEMVER", events: [{ introduced: "1.2.0" }, { fixed: "3.5.0" }] }] }],
}];
const snyk = { vulnerabilities: [{
  packageName: "select2", severity: "high", id: "SNYK-TEST-SELECT2",
  title: "XSS in option rendering", fixedIn: ["4.0.6"],
  identifiers: { CVE: ["CVE-2016-10744"] },
  semver: { vulnerable: ["<4.0.6"] }, cvssScore: 7.4,
}] };

const autoTry = await probe.evaluate(async () =>
  (await chrome.storage.local.get("dbAutoTry")).dbAutoTry || 0);
check("missing databases: download tried on start", () => autoTry > 0);

await probe.evaluate(async ([o, s]) => {
  await chrome.runtime.sendMessage({ type: "loadDb", kind: "osv", payload: o });
  await chrome.runtime.sendMessage({ type: "loadDb", kind: "snyk", payload: s });
}, [osv, snyk]);
const inv2 = await probe.evaluate(async (id) =>
  await chrome.runtime.sendMessage({ type: "getInventory", tabId: id }), tab);
const by2 = (n) => inv2.rows.find((r) => r.component === n);

console.log("\nseverity");
for (const r of inv2.rows.filter((x) => x.vulns.length)) {
  console.log(`  ${pad(r.max_severity, 9)} ${pad(r.component, 14)} ` +
    r.vulns.map((v) => `${v.cve || v.id}(${v.severity_label}/${v.source})`).join(" "));
}
check("Lodash reported Critical", () => by2("Lodash")?.max_severity === "Critical");
check("GHSA MODERATE normalised to Medium", () => by2("jQuery")?.max_severity === "Medium");
check("Select2 High, from Snyk only",
  () => by2("Select2")?.max_severity === "High" && by2("Select2").vulns[0].source === "snyk");
check("loading a database re-scored without a rescan",
  () => inv2.assets.length === inv.assets.length);

// --- the UI renders and agrees with the engine ---------------------------
// In-scope only: hidden (not deleted) outside scope, back when in scope, and an
// out-of-scope page is never scanned.
const setScope = (settings) => probe.evaluate(async (st) =>
  await chrome.runtime.sendMessage({ type: "setSettings", settings: st }), settings);
const invOf = (id) => probe.evaluate(async (t) =>
  await chrome.runtime.sendMessage({ type: "getInventory", tabId: t }), id);
console.log("\nin-scope only");
await setScope({ scopeOnly: true, scopeHosts: "acme.tld" });
const outInv = await invOf(tab);
check("out of scope: rows hidden, count kept", () => outInv.rows.length === 0
  && outInv.scope.inScope === false && outInv.scope.hidden === inv2.rows.length);
const page2 = await ctx.newPage();
await page2.goto(`http://127.0.0.1:${PORT}/?again`, { waitUntil: "networkidle" });
await page2.waitForTimeout(2500);
const tab2 = await probe.evaluate(async () => {
  const t = (await chrome.tabs.query({})).find((x) => x.url && x.url.includes("?again"));
  return t ? t.id : null;
});
const inv3 = await invOf(tab2);
check("out of scope: a new page is not scanned at all", () => inv3.assets.length === 0 && !inv3.runtimeSeen);
await page2.close();
await setScope({ scopeOnly: true, scopeHosts: "127.0.0.1" });
const inInv = await invOf(tab);
check("in scope: rows come back", () => inInv.rows.length === inv2.rows.length
  && inInv.scope.inScope === true && inInv.scope.source === "list");
await setScope({ scopeOnly: true, scopeHosts: "" });
const noneInv = await invOf(tab);
check("no scope set: rows shown, marked unknown", () => noneInv.rows.length === inv2.rows.length
  && noneInv.scope.inScope === null);
await setScope({ scopeOnly: false });

console.log("\nretire.js in-page reads");
// retire.js database with an in-page read ("func"); the collector reads it as a path
await probe.evaluate(async (id) => {
  await chrome.runtime.sendMessage({ type: "loadDb", kind: "retire", payload: {
    tinyMCE: { extractors: { func: ["tinyMCE.majorVersion + '.'+ tinyMCE.minorVersion"] },
      vulnerabilities: [{ below: "4.2.4", severity: "medium", identifiers: { CVE: ["CVE-TEST-TINYMCE"], summary: "test" } }] },
    jsinvtestlib: { extractors: { func: ["jsinvTestLib.VERSION"] },
      vulnerabilities: [{ below: "2.0.0", severity: "high", identifiers: { CVE: ["CVE-TEST-DBREAD"], summary: "test" } }] } } });
  await chrome.runtime.sendMessage({ type: "rescan", tabId: id });
}, tab);
await page.waitForTimeout(3000);
const inv4 = await probe.evaluate(async (id) =>
  await chrome.runtime.sendMessage({ type: "getInventory", tabId: id }), tab);
check("TinyMCE 4.0.20 (window.tinyMCE) found with its retire.js CVE", () =>
  inv4.rows.some((r) => /tinymce/i.test(r.component) && r.version === "4.0.20" && r.vulns.some((v) => v.cve === "CVE-TEST-TINYMCE")));
check("a library known only to the database is read by its property path", () =>
  inv4.rows.some((r) => /jsinvtestlib/i.test(r.component) && r.version === "1.2.3" && r.vulns.some((v) => v.cve === "CVE-TEST-DBREAD")));

const popup = await ctx.newPage();
const popupErrors = [];
popup.on("pageerror", (e) => popupErrors.push(e.message));
popup.on("console", (m) => { if (m.type() === "error") popupErrors.push(m.text()); });
await popup.goto(`chrome-extension://${extId}/popup.html`);
await popup.waitForTimeout(1600);
const rows = await popup.locator(".row").count();
const selftest = await popup.evaluate(async () => {
  const m = await import("./selftest.js");
  const { passed, failed: f } = m.runSelftest();
  return { passed, failed: f };
});
console.log(`\npopup: ${rows} rows, self-test ${selftest.passed} passed / ${selftest.failed} failed`);
check("popup renders one row per component", () => rows === inv4.rows.length);
check("popup raised no errors", () => popupErrors.length === 0);
check("in-browser self-test passes", () => selftest.failed === 0);
await popup.screenshot({ path: path.join(os.tmpdir(), "jsinv-popup.png") });

const opts = await ctx.newPage();
const optErrors = [];
opts.on("pageerror", (e) => optErrors.push(e.message));
await opts.goto(`chrome-extension://${extId}/options.html`);
await opts.waitForTimeout(700);
check("options page raised no errors", () => optErrors.length === 0);
await opts.screenshot({ path: path.join(os.tmpdir(), "jsinv-options.png"), fullPage: true });

if (popupErrors.length) console.log("\npopup errors:", popupErrors.slice(0, 5));
if (optErrors.length) console.log("options errors:", optErrors.slice(0, 5));

console.log(`\n${failed ? `${failed} CHECKS FAILED` : "ALL CHECKS PASSED"}`);
offsite.close();
await ctx.close();
server.close();
fs.rmSync(ROOT, { recursive: true, force: true });
process.exit(failed ? 1 : 0);
