// bridge.js - ISOLATED-world content script.
//
// MAIN-world scripts share the page's globals (which is the point of collector.js)
// but have no api.runtime access. This relays their findings to the service
// worker, and relays rescan requests back.
//
// TRUST BOUNDARY. This channel is NOT private to the extension, and an earlier
// version of this comment wrongly claimed it was. ev.source === window is true
// for the page's own scripts, and the __jsinv marker is a constant sitting in
// the MAIN world where any page script can read it. A hostile page can therefore
// post a forged "runtime" message and both invent components and choose URLs.
//
// That is unavoidable: MAIN-world code has no chrome.runtime, so postMessage is
// the only way across. It is contained instead:
//   - findings from here are tagged origin "runtime", so a reader can discount them
//   - URLs from here go through analyzeDiscovered(), which applies the scope
//     check, so a forged list cannot send an authenticated fetch off-origin

(() => {
  "use strict";
  if (window.__jsinvBridgeLoaded) return;
  window.__jsinvBridgeLoaded = true;

  // Content scripts cannot be ES modules, so the platform.js shim is inlined
  // here. Firefox's `browser` is promise-based; Chromium only has `chrome`.
  const api = globalThis.browser ?? globalThis.chrome;

  // Report this document the moment it starts loading. Content scripts are injected
  // by the browser regardless of service-worker state, so this is the one signal that
  // survives an MV3 cold start - and sending it WAKES the worker. Without it, the
  // first hops of a redirect chain (an SSO or consent interstitial carrying its own
  // libraries) can be missed entirely because webRequest listeners were not yet live.
  try {
    api.runtime.sendMessage({ type: "pageSeen", url: location.href });
  } catch { /* worker starting; the collector sweep will report again */ }

  window.addEventListener("message", (ev) => {
    if (ev.source !== window) return;
    const msg = ev.data;
    if (!msg || msg.__jsinv !== true) return;
    if (msg.kind === "runtime") {
      try {
        api.runtime.sendMessage({ type: "runtime", data: msg.data });
      } catch { /* service worker restarting; the next sweep will retry */ }
    } else if (msg.kind === "error") {
      try {
        api.runtime.sendMessage({ type: "collectorError", error: msg.error });
      } catch { /* ignore */ }
    }
  });

  // retire.js's in-page version reads come from the loaded database, so new
  // database entries are evaluated without an extension update.
  // Asked again on every rescan, so a database loaded after the page counts.
  const pushFuncs = () => {
    try {
      return Promise.resolve(api.runtime.sendMessage({ type: "retireFuncs" })).then((r) => {
        if (r && Array.isArray(r.funcs) && r.funcs.length) {
          window.postMessage({ __jsinv: true, kind: "funcs", funcs: r.funcs }, "*");
        }
      }).catch(() => { /* no database loaded yet */ });
    } catch { return Promise.resolve(); /* worker starting */ }
  };
  pushFuncs();

  // Popup -> page: ask the MAIN-world collector to sweep again.
  api.runtime.onMessage.addListener((msg, _sender, respond) => {
    if (msg && msg.type === "rescanPage") {
      pushFuncs().then(() => window.postMessage({ __jsinv: true, kind: "rescan" }, "*"));
      respond({ ok: true });
    }
    return false;
  });
})();
