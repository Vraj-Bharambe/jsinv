// tests/firefox-redirect.mjs - the Firefox build in a real Firefox: scanning, and
// how the extension's own requests treat a redirect. Chromium's side is in e2e.mjs.
//
//   node tests/firefox-redirect.mjs
//   FIREFOX=/path/to/firefox GECKODRIVER=/path/to/geckodriver node tests/firefox-redirect.mjs
//
// Speaks WebDriver to geckodriver directly, so there is nothing to install from npm.

import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import http from "node:http";
import path from "node:path";

const EXT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "extension", "firefox");
const PORT = Number(process.env.JSINV_PORT || 8861), OFFSITE = PORT + 1, DRIVER = PORT + 2;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ------------------------------------------------------------------ fixture
const JS = "application/javascript";
const PAGES = {
  "/": ["text/html", '<script src="/app.js"></script><script src="/sw.js"></script>'],
  "/app.js": [JS, "/*! jQuery v1.12.4 */"],
  // nothing on the page loads these two: only the extension asks for them
  "/sw.js": [JS, 'self.__precacheManifest=[{"url":"/moved/old.js"},{"url":"/go/vendor.js"}];'],
  "/static/new-home.js": [JS, "/*! Chart.js v2.9.3 */"],
};
const MOVED = {
  "/moved/old.js": "/static/new-home.js",
  "/go/vendor.js": `http://127.0.0.1:${OFFSITE}/vendor.js`,
};
const hits = [];
let offsiteHits = 0;
const server = http.createServer((req, res) => {
  hits.push(req.url);
  if (MOVED[req.url]) return res.writeHead(302, { Location: MOVED[req.url] }).end();
  const [type, body] = PAGES[req.url] || ["text/plain", ""];
  res.writeHead(body ? 200 : 404, { "Content-Type": type }).end(body);
}).listen(PORT);
const offsite = http.createServer((req, res) => {
  offsiteHits++;
  res.writeHead(200, { "Content-Type": JS }).end("/*! Backbone.js 1.1.0 */");
}).listen(OFFSITE);

// ------------------------------------------------------------------ WebDriver
const driver = spawn(process.env.GECKODRIVER || "geckodriver",
  ["--port", String(DRIVER), "--allow-system-access"], { stdio: "ignore" });
driver.on("error", (e) => { console.error(`geckodriver: ${e.message}`); process.exit(2); });
let session = "";
async function wd(method, url, body) {
  const r = await fetch(`http://127.0.0.1:${DRIVER}${session}${url}`,
    { method, headers: { "Content-Type": "application/json" }, body: body && JSON.stringify(body) });
  const { value } = await r.json();
  if (!r.ok) throw new Error(`${url}: ${value.error}: ${value.message}`);
  return value;
}
const run = (script, ...args) => wd("POST", "/execute/async", { script, args });

let failed = 0;
const check = (label, ok) => {
  if (!ok) failed++;
  console.log(`  ${ok ? "ok  " : "FAIL"}  ${label}`);
};

try {
  for (let i = 0; ; i++) {
    try { await wd("GET", "/status"); break; } catch (e) { if (i > 50) throw e; await sleep(100); }
  }
  const caps = await wd("POST", "/session", { capabilities: { alwaysMatch: { "moz:firefoxOptions": {
    args: ["-headless"], ...(process.env.FIREFOX && { binary: process.env.FIREFOX }),
    // No proxy, or the local fixture is unreachable; the database hosts resolve to this
    // machine, so the extension's automatic download fails at once instead of running.
    prefs: { "network.proxy.type": 0,
      "network.dns.localDomains": "raw.githubusercontent.com,osv-vulnerabilities.storage.googleapis.com" },
  } } } });
  session = `/session/${caps.sessionId}`;
  console.log(`Firefox ${caps.capabilities.browserVersion}`);
  await wd("POST", "/timeouts", { script: 20000 });
  await wd("POST", "/moz/addon/install", { path: EXT, temporary: true });

  // The popup page is where a test can talk to the background. WebDriver will not
  // navigate to it, so Firefox's own context opens it in a tab.
  await wd("POST", "/moz/context", { context: "chrome" });
  await run(`const done = arguments[0];
    const { mozExtensionHostname } = WebExtensionPolicy.getByID("jsinv@local.tool");
    gBrowser.addTrustedTab("moz-extension://" + mozExtensionHostname + "/popup.html");
    done();`);
  await wd("POST", "/moz/context", { context: "content" });
  const site = await wd("GET", "/window");
  let ext;
  for (let i = 0; !ext && i < 50; i++) {
    ext = (await wd("GET", "/window/handles")).find((h) => h !== site);
    await sleep(100);
  }
  await wd("POST", "/window", { handle: ext });
  const ask = (msg) => run(`const done = arguments[1];
    browser.runtime.sendMessage(arguments[0]).then(done, (e) => done({ error: String(e) }));`, msg);
  for (let i = 0; !(await ask({ type: "dbInfo" }))?.ok; i++) {
    if (i > 50) throw new Error("extension background never answered");
    await sleep(200);
  }

  await wd("POST", "/window", { handle: site });
  await wd("POST", "/url", { url: `http://127.0.0.1:${PORT}/` });
  await wd("POST", "/window", { handle: ext });
  const tabId = await run(`const done = arguments[1];
    browser.tabs.query({}).then((t) => done(t.find((x) => (x.url || "").startsWith(arguments[0])).id));`,
    `http://127.0.0.1:${PORT}/`);
  let inv;
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    inv = await ask({ type: "getInventory", tabId });
    if (i > 8 && !inv.scanning) break;
  }
  const version = (n) => inv.rows.find((r) => r.component === n)?.version;
  check("a script on the page is scanned", version("jQuery") === "1.12.4");
  check("the extension asked for both moved files",
    hits.includes("/moved/old.js") && hits.includes("/go/vendor.js"));
  check("a redirect on the same origin is followed and scanned", version("Chart.js") === "2.9.3");
  check("a redirect to another origin is not followed", offsiteHits === 0 && !version("Backbone.js"));
  if (failed) console.log(JSON.stringify({ hits, rows: inv.rows.map((r) => `${r.component} ${r.version}`),
    redirects: inv.redirects, errors: inv.errors }, null, 1));
} catch (e) {
  failed++;
  console.error(e);
} finally {
  if (session) await wd("DELETE", "").catch(() => {});
  driver.kill();
  server.close();
  offsite.close();
}
console.log(failed ? `${failed} failed` : "4 passed");
process.exit(failed ? 1 : 0);
