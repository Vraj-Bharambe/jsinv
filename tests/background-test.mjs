// tests/background-test.mjs - which requests the extension's background makes, and
// in what order. Runs the real background.js in Node against a fake browser API and
// a fake site; tests/e2e.mjs covers a few of these paths in a real browser.
//
//   node tests/background-test.mjs

import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const check = (name, got, want) => {
  if (JSON.stringify(got) === JSON.stringify(want)) passed++;
  else { failed++; console.log(`FAIL ${name}\n  got:  ${JSON.stringify(got)}\n  want: ${JSON.stringify(want)}`); }
};

const APP = "https://app.test";
const site = {
  "/": ["text/html", '<script id="__NEXT_DATA__">{"buildId":"b1"}</script><script>location.href = "/next";</script>'
    + '<script>top.location = "https://off.test/x";</script>'],
  "/next": ["text/html", '<meta name="generator" content="WordPress 6.4.2">'],
  "/app.js": ["application/javascript", "/*! Vue.js v2.6.14 */\n//# sourceMappingURL=maps/app.map"],
  "/maps/app.map": ["application/json", JSON.stringify({ version: 3, sources: ["a.js"], sourcesContent: ["/*! Knockout v3.4.0 */"] })],
  "/bare.js": ["application/javascript", "/*! Backbone.js 1.1.0 */"],
  "/_next/static/b1/_buildManifest.js": ["application/javascript", "/*! Axios v0.19.0 */"],
  "/asset-manifest.json": ["application/json", '{"files":{"k.js":"/app.js","l.js":"/bare.js","m":"/logo.png"}}'],
};

// ---------------------------------------------------------------- a fake browser
const listeners = {};
const event = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
const area = () => {
  const data = {};
  return { data,
    get: async (k) => Object.fromEntries([k].flat().filter((x) => x in data).map((x) => [x, data[x]])),
    set: async (o) => { Object.assign(data, structuredClone(o)); },
    remove: async (k) => { for (const x of [k].flat()) delete data[x]; } };
};
const local = area();
// autoDb off: a test downloads nothing. autoScan off: only what is asked for below.
local.data.settings = { autoDb: false, autoScan: false };
globalThis.chrome = {
  storage: { local, session: area() },
  webRequest: { onCompleted: event("completed"), onBeforeRedirect: event("redirect"), onHeadersReceived: event("headers") },
  webNavigation: { onCommitted: event("committed") },
  tabs: { onRemoved: event("removed"), sendMessage: async () => {}, get: async () => ({ url: `${APP}/` }) },
  runtime: { onMessage: event("message"), onInstalled: event("installed"), onStartup: event("startup") },
  action: { setBadgeText() {}, setBadgeBackgroundColor() {} },
};
let asked = [];
globalThis.fetch = async (url) => {
  const u = new URL(url);
  asked.push(u.origin === APP ? u.pathname : u.href);
  const [type, body] = site[u.pathname] || [];
  return body === undefined || u.origin !== APP ? new Response("", { status: 404 })
    : new Response(body, { headers: { "content-type": type } });
};
const send = (msg, sender = {}) => new Promise((resolve) => { listeners.message(msg, sender, resolve); });
const settle = () => new Promise((r) => setTimeout(r, 50));

await import(pathToFileURL(path.join(REPO, "jsinv-ext", "background.js")).href);

// ---------------------------------------------------------------- a scan
await send({ type: "rescan", tabId: 1 });
await settle();
const probes = ["/asset-manifest.json", "/build-manifest.json", "/manifest.json", "/static/asset-manifest.json",
  "/static/js/manifest.json", "/assets/manifest.json", "/precache-manifest.js", "/sw.js", "/service-worker.js",
  "/serviceworker.js", "/mix-manifest.json", "/rev-manifest.json", "/webpack-assets.json",
  "/.vite/manifest.json", "/dist/.vite/manifest.json", "/build/manifest.json"];
check("the page, its Next.js manifests, then its client redirect, in that order", asked.slice(0, 5),
  ["/", "/_next/static/b1/_buildManifest.js", "/_next/static/b1/_buildManifest.js.map",
    "/_next/static/b1/_ssgManifest.js", "/next"]);
// Scripts a manifest lists are at the depth limit: fingerprinted, their source maps not read.
check("then the manifest probes and what they list", [...asked.slice(5)].sort(),
  [...probes, "/app.js", "/bare.js"].sort());
check("nothing is asked for twice, or off the page's origin", asked.length, new Set(asked).size);
check("no other host", asked.filter((u) => u.startsWith("http")), []);

let inv = await send({ type: "getInventory", tabId: 1 });
check("components", inv.rows.map((r) => `${r.component} ${r.version}`).sort(),
  ["Axios 0.19.0", "Backbone.js 1.1.0", "Next.js ", "Vue.js 2.6.14", "WordPress 6.4.2"]);
check("client redirects recorded", inv.redirects.map((r) => `${r.status} ${r.to}`).sort(),
  [`client ${APP}/next`, "client https://off.test/x"]);
check("the off-origin one is counted as skipped", inv.outOfScope, 1);

await send({ type: "setSettings", settings: { fetchMaps: false, probeManifests: false } });
asked = [];
await send({ type: "rescan", tabId: 1 });
await settle();
check("maps and manifest probes off", asked,
  ["/", "/_next/static/b1/_buildManifest.js", "/_next/static/b1/_ssgManifest.js", "/next"]);

// ---------------------------------------------------------------- moving to another host
const from = (url) => ({ tab: { id: 1 }, url });
await send({ type: "pageSeen", url: `${APP}/two` }, from());
inv = await send({ type: "getInventory", tabId: 1 });
check("same host: the inventory is kept", inv.rows.length > 0, true);
await send({ type: "pageSeen", url: "https://b.test/" }, from());
inv = await send({ type: "getInventory", tabId: 1 });
check("another host: a fresh inventory that keeps the redirect chain and history",
  [inv.origin, inv.rows.length, inv.assets.length, inv.redirects.length, inv.navigations],
  ["https://b.test", 0, 0, 2, [`${APP}/two`, "https://b.test/"]]);

await send({ type: "setSettings", settings: { autoScan: true, fetchMaps: true } });
asked = [];
listeners.completed({ tabId: 1, type: "main_frame", url: `${APP}/next`, method: "GET", statusCode: 200 });
listeners.completed({ tabId: 1, type: "script", url: `${APP}/app.js`, method: "GET", statusCode: 200 });
listeners.completed({ tabId: 1, type: "xmlhttprequest", url: `${APP}/pay.json`, method: "POST", statusCode: 200 });
await settle();
inv = await send({ type: "getInventory", tabId: 1 });
check("a loaded page on a third host starts fresh, keeping the chain, not the history",
  [inv.origin, inv.redirects.length, inv.navigations], [APP, 2, [`${APP}/next`]]);
check("what the browser loads is scanned, with its source map; its POST is not repeated",
  asked.sort(), ["/app.js", "/maps/app.map", "/next"]);
check("the source map's own sources are fingerprinted",
  inv.rows.some((r) => r.component === "Knockout" && r.version === "3.4.0"), true);

console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
