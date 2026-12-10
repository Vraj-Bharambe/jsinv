// collector.js - MAIN-world content script. The runtime oracle.
//
// This is the piece static scanning cannot replicate. It reads versions off LIVE
// objects the way Wappalyzer does - window.jQuery.fn.jquery, window.litHtmlVersions -
// which is instant and exact, and works for components whose version string does not
// exist anywhere in the shipped files. Lit is the canonical case: in a production
// build the version registration is inside a DEV_MODE guard and gets tree-shaken,
// so "2.8.0" appears in no file, yet window.litHtmlVersions holds it at runtime.
//
// It also reports every resource the page actually fetched
// (performance.getEntriesByType("resource")), which is the real asset list including
// lazily loaded chunks - no crawling or chunk-guessing required.
//
// Runs in the MAIN world so it shares the page's global object. It touches nothing:
// reads only, no page state is modified. Results go to bridge.js via window.postMessage
// because MAIN-world scripts have no chrome.runtime access.

(() => {
  "use strict";
  if (window.__jsinvCollectorLoaded) return;
  window.__jsinvCollectorLoaded = true;

  const ALIAS = { Hammer: "Hammer.js", Slick: "Slick Carousel", moment: "Moment.js" };
  const isVer = (v) => /^\d+(\.\d+){0,3}([-+][\w.]+)?$/.test(String(v == null ? "" : v));
  const str = (v) => (typeof v === "string" || typeof v === "number") ? String(v) : "";

  // retire.js's "func" extractors are JS expressions it runs with eval. eval is
  // blocked by most CSPs and would run whatever the database says, so this reads
  // them instead: globals, property paths, [index], ||, &&, + and ?:, plus a few
  // read-only calls. Anything else (require(), new X(), calling page functions
  // other than these) yields undefined.
  const CALLS = new Set(["toString", "split", "getAttribute", "querySelector"]);
  function evalRead(src) {
    const toks = src.match(/\s*(\|\||&&|[.()[\]?:+,]|'[^']*'|"[^"]*"|\d+(?:\.\d+)?|[A-Za-z_$][\w$]*|\S)/g) || [];
    let i = 0;
    const peek = () => (toks[i] || "").trim(), next = () => (toks[i++] || "").trim();
    const expect = (t) => { if (next() !== t) throw new Error("expected " + t); };
    const NONE = {};
    const val = (v) => (v === NONE ? undefined : v);
    function primary() {
      const t = next();
      if (t === "(") { const v = ternary(); expect(")"); return v; }
      if (/^['"]/.test(t)) return t.slice(1, -1);
      if (/^\d/.test(t)) return Number(t);
      if (t === "new") throw new Error("new");
      if (t === "undefined") return undefined;
      if (t === "window") return window;
      if (t === "document") return document;
      if (/^[A-Za-z_$]/.test(t)) return t in window ? window[t] : undefined;
      throw new Error("token " + t);
    }
    function postfix() {
      let v = primary(), owner = null, key = null;
      for (;;) {
        const t = peek();
        if (t === ".") { next(); owner = v; key = next(); v = v == null ? undefined : v[key]; }
        else if (t === "[") { next(); const k = ternary(); expect("]"); owner = v; key = k; v = v == null ? undefined : v[k]; }
        else if (t === "(") {
          next(); const args = [];
          while (peek() !== ")") { args.push(ternary()); if (peek() === ",") next(); else break; }
          expect(")");
          v = owner != null && CALLS.has(key) && typeof v === "function" ? v.apply(owner, args) : undefined;
          owner = key = null;
        } else return v;
      }
    }
    function add() { let v = postfix(); while (peek() === "+") { next(); v = v + postfix(); } return v; }
    function and() { let v = add(); while (peek() === "&&") { next(); const r = add(); v = v && r; } return v; }
    function or() { let v = and(); while (peek() === "||") { next(); const r = and(); v = v || r; } return v; }
    function ternary() {
      const c = or();
      if (peek() !== "?") return c;
      next(); const a = ternary(); expect(":"); const b = ternary();
      return c ? a : b;
    }
    const v = val(ternary());
    if (i < toks.length) throw new Error("trailing input");
    return v;
  }
  let retireFuncs = [];

  function collect() {
    const out = {
      url: location.href, title: document.title,
      collected: new Date().toISOString(),
      components: [], scripts: [], customElements: [], notes: [],
    };
    const seen = new Set();
    const add = (rawName, version, source) => {
      const name = ALIAS[rawName] || rawName;
      const key = name + "@" + (version || "");
      if (seen.has(key)) return;
      seen.add(key);
      out.components.push({ name, version: version || "", source });
    };

    // ---- 1. known globals: the exact reads Wappalyzer performs ----------
    const probes = [
      ["jQuery", () => window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery],
      ["jQuery UI", () => window.jQuery && window.jQuery.ui && window.jQuery.ui.version],
      ["jQuery Migrate", () => window.jQuery && window.jQuery.migrateVersion],
      ["AngularJS", () => window.angular && window.angular.version && window.angular.version.full],
      ["Vue.js", () => (window.Vue && window.Vue.version) || (window.__VUE__ && "detected")],
      ["React", () => window.React && window.React.version],
      ["React DOM", () => window.ReactDOM && window.ReactDOM.version],
      ["Preact", () => window.preact && window.preact.version],
      ["Lodash", () => window._ && window._.VERSION],
      ["Underscore.js", () => window._ && !window._.chain && window._.VERSION],
      ["Moment.js", () => window.moment && window.moment.version],
      ["Axios", () => window.axios && window.axios.VERSION],
      ["D3.js", () => window.d3 && window.d3.version],
      ["Backbone.js", () => window.Backbone && window.Backbone.VERSION],
      ["Ember.js", () => window.Ember && window.Ember.VERSION],
      ["Handlebars.js", () => window.Handlebars && window.Handlebars.VERSION],
      ["Knockout", () => window.ko && window.ko.version],
      ["Modernizr", () => window.Modernizr && window.Modernizr._version],
      ["CKEditor", () => window.CKEDITOR && window.CKEDITOR.version],
      ["CKEditor 5", () => window.CKEDITOR_VERSION],
      ["TinyMCE", () => window.tinymce && (window.tinymce.majorVersion + "." + window.tinymce.minorVersion)],
      ["DOMPurify", () => window.DOMPurify && window.DOMPurify.version],
      ["Hammer.js", () => window.Hammer && window.Hammer.VERSION],
      ["Highcharts", () => window.Highcharts && window.Highcharts.version],
      ["Chart.js", () => window.Chart && window.Chart.version],
      ["Leaflet", () => window.L && window.L.version],
      ["three.js", () => window.THREE && window.THREE.REVISION],
      ["Swiper", () => window.Swiper && window.Swiper.version],
      ["Bootstrap", () => (window.bootstrap && window.bootstrap.Tooltip && window.bootstrap.Tooltip.VERSION) ||
        (window.jQuery && window.jQuery.fn && window.jQuery.fn.tooltip &&
         window.jQuery.fn.tooltip.Constructor && window.jQuery.fn.tooltip.Constructor.VERSION)],
      ["Quill", () => window.Quill && window.Quill.version],
      ["MathJax", () => window.MathJax && window.MathJax.version],
      ["Alpine.js", () => window.Alpine && window.Alpine.version],
      ["htmx", () => window.htmx && window.htmx.version],
      ["Socket.IO client", () => window.io && window.io.version],
      ["Sentry Browser SDK", () => window.Sentry && window.Sentry.SDK_VERSION],
      ["Firebase", () => window.firebase && window.firebase.SDK_VERSION],
      ["Polymer", () => window.Polymer && window.Polymer.version],
      ["Prototype.js", () => window.Prototype && window.Prototype.Version],
      ["MooTools", () => window.MooTools && window.MooTools.version],
      ["Dojo", () => window.dojo && window.dojo.version && String(window.dojo.version)],
      ["Ext JS", () => window.Ext && window.Ext.versions && window.Ext.versions.extjs &&
        String(window.Ext.versions.extjs)],
      ["RequireJS", () => window.requirejs && window.requirejs.version],
      ["crypto-js", () => window.CryptoJS && window.CryptoJS.version],
      ["DataTables", () => window.jQuery && window.jQuery.fn && window.jQuery.fn.dataTable &&
        window.jQuery.fn.dataTable.version],
      ["Select2", () => window.jQuery && window.jQuery.fn && window.jQuery.fn.select2 &&
        window.jQuery.fn.select2.amd && "detected"],
      ["Video.js", () => window.videojs && window.videojs.VERSION],
      ["PDF.js", () => window.pdfjsLib && window.pdfjsLib.version],
      ["Next.js", () => window.__NEXT_DATA__ &&
        (window.__NEXT_DATA__.buildId ? "buildId " + window.__NEXT_DATA__.buildId : "detected")],
      ["Nuxt", () => window.__NUXT__ && "detected"],
      ["Stencil", () => window.__stencil_getAssetPath && "detected"],
      ["Stimulus", () => window.Stimulus && "detected"],
      ["Turbo", () => window.Turbo && "detected"],
    ];
    for (const [name, fn] of probes) {
      try {
        const v = str(fn());
        if (v) add(name, isVer(v) ? v : "", "window." + name);
      } catch { /* a throwing getter must not stop the sweep */ }
    }

    // ---- 1b. retire.js's in-page reads, from the loaded database --------
    const norm = (n) => String(n).toLowerCase().replace(/[^a-z0-9]/g, "").replace(/js$/, "");
    const have = new Set(out.components.map((c) => norm(c.name) + "@" + c.version));
    for (const [name, exprs] of retireFuncs) {
      for (const src of exprs) {
        let v;
        try { v = str(evalRead(src)); } catch { continue; }
        if (!v || !isVer(v)) continue;
        if (!have.has(norm(name) + "@" + v)) add(name, v, "retire.js read: " + src.slice(0, 80));
        break;
      }
    }

    // ---- 2. runtime version registries (Lit and friends) ----------------
    // This is the ONLY place a Lit dev-build version exists at runtime.
    try {
      for (const k of Object.getOwnPropertyNames(window)) {
        if (!/Versions$/.test(k)) continue;
        let arr;
        try { arr = window[k]; } catch { continue; }
        if (Array.isArray(arr) && arr.length) {
          const base = k.replace(/Versions$/, "").replace(/(?!^)([A-Z])/g, "-$1").toLowerCase();
          for (const v of arr) {
            const s = str(v);
            if (s) add(base, isVer(s) ? s : "", "window." + k);
          }
        }
      }
    } catch { /* ignore */ }

    // ---- 3. generic sweep: any global exposing a version-looking prop ----
    // Two guards, both learned from false positives:
    //   - browser built-ins expose VERSION as an enum constant (WebGLRenderingContext
    //     .VERSION is 7938), so native constructors are skipped outright;
    //   - the generic path requires a DOTTED version, since a bare integer is far
    //     more likely to be an enum or a build counter than a library version.
    const isNative = (o) => {
      try {
        return typeof o === "function" && /\[native code\]/.test(Function.prototype.toString.call(o));
      } catch { return false; }
    };
    const isDotted = (v) => /^\d+\.\d+/.test(String(v == null ? "" : v));
    try {
      for (const k of Object.getOwnPropertyNames(window)) {
        if (/^(webkit|moz|on|chrome)/i.test(k)) continue;
        // DOM and Web API surface: Element, HTMLDivElement, WebGLRenderingContext, ...
        if (/(Element|Event|Context|Observer|Error|Array|Buffer|Stream|Worker|Request|Response|Node|Document|Window|Promise|Proxy|Reflect|Intl|Atomics)$/.test(k)) continue;
        let o;
        try { o = window[k]; } catch { continue; }
        if (!o || (typeof o !== "object" && typeof o !== "function")) continue;
        if (isNative(o)) continue;
        for (const prop of ["version", "VERSION", "Version", "SDK_VERSION", "REVISION", "_version"]) {
          let v;
          try { v = o[prop]; } catch { continue; }
          if (isVer(v) && isDotted(v)) {
            add(k, String(v), `window.${k}.${prop}`);
            break;
          }
        }
      }
    } catch { /* ignore */ }

    // ---- 4. DOM-level markers ------------------------------------------
    try {
      const ng = document.querySelector("[ng-version]");
      if (ng) add("Angular", ng.getAttribute("ng-version"), "ng-version attribute");
      if (document.querySelector("[data-reactroot],[data-reactid]")) {
        add("React", "", "DOM marker");
      }
      const gen = document.querySelector('meta[name="generator"]');
      if (gen) {
        const c = gen.getAttribute("content") || "";
        const m = c.match(/([0-9]+(?:\.[0-9]+){0,3})/);
        const gn = c.replace(/^\s*(?:powered|built|made|generated|created)\s+(?:by|with|using)\s+/i, "").trim();
        let name = gn.split(/\s+v?\.?\d|\s+ver(?:sion)?\b|\s+[-|(\u2013]|[;,|(]/i)[0].trim();
        if (!name || name.length > 40) name = gn.split(/\s+/)[0] || "";
        if (c) add(name, m ? m[1] : "", "meta generator");
      }
      const tags = new Set();
      for (const el of document.querySelectorAll("*")) {
        if (el.tagName.includes("-")) tags.add(el.tagName.toLowerCase());
      }
      out.customElements = [...tags].slice(0, 200);
      if (tags.size) out.notes.push(`${tags.size} custom elements present (web components in use)`);
    } catch { /* ignore */ }

    // ---- 5. every resource the browser actually fetched ------------------
    // The real asset list, lazy chunks included. No crawling needed.
    try {
      const res = performance.getEntriesByType("resource")
        .filter((r) => /script|link|fetch|xmlhttprequest|other/.test(r.initiatorType) ||
                       /\.(m?js|css|json|map)(\?|$)/i.test(r.name))
        .map((r) => r.name);
      const inline = [...document.querySelectorAll("script[src]")].map((s) => s.src);
      out.scripts = [...new Set([...res, ...inline])]
        .filter((u) => typeof u === "string" && u.startsWith("http"));
    } catch { /* ignore */ }

    return out;
  }

  function send() {
    try {
      const data = collect();
      window.postMessage({ __jsinv: true, kind: "runtime", data }, "*");
    } catch (e) {
      window.postMessage({ __jsinv: true, kind: "error", error: String(e) }, "*");
    }
  }

  // Collect now, then again after the app has had time to lazy-load. An SPA
  // typically registers most of its libraries well after document_idle.
  send();
  setTimeout(send, 1500);
  setTimeout(send, 5000);

  // Re-collect on demand (the panel's Scan step) and after SPA navigation.
  window.addEventListener("message", (ev) => {
    if (ev.source !== window || !ev.data || !ev.data.__jsinv) return;
    if (ev.data.kind === "rescan") send();
    if (ev.data.kind === "funcs" && Array.isArray(ev.data.funcs)) {
      retireFuncs = ev.data.funcs.filter((f) => Array.isArray(f) && Array.isArray(f[1])).slice(0, 500);
      send();
    }
  });
  let lastHref = location.href;
  setInterval(() => {
    if (location.href !== lastHref) {
      lastHref = location.href;
      setTimeout(send, 800);
    }
  }, 1000);
})();
