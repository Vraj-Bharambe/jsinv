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
  const isVer = (v) => /^\d+(\.\d+){0,3}([-+][\w.+-]+)?$/.test(String(v == null ? "" : v));
  const str = (v) => (typeof v === "string" || typeof v === "number") ? String(v) : "";

  // retire.js's "func" extractors, read as data and never executed: a property
  // path such as "angular.version.full", or paths joined by || (first one present)
  // and && (the last, when all are present). An expression with anything else in
  // it (a call, "+", "new", a literal) is skipped; the few retire.js has of those
  // are hand-written probes above (TinyMCE, pendo, three.js, jPlayer, Dojo, Angular).
  const PATH = /^\s*(?:window\.)?([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|\[\d+\])*)\s*$/;
  function readPath(path) {
    let v = window;
    for (const k of path.split(/\.|\[(\d+)\]/).filter(Boolean)) {
      if (v == null) return undefined;
      v = v[k];
    }
    return v;
  }
  function readExpr(src) {
    for (const alt of String(src).split("||")) {
      let v;
      for (const part of alt.split("&&")) {
        const m = PATH.exec(part);
        if (!m) return undefined;
        v = readPath(m[1]);
        if (!v) break;
      }
      if (v) return v;
    }
    return undefined;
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
    // Underscore and Lodash both live at window._ and both set VERSION. Underscore never
    // passed 1.x and never had forIn, which every full Lodash build has.
    // shortcut: Lodash 0.x/1.x "underscore" builds read as Underscore; tell them apart if one turns up.
    const isUnderscore = () => !window._.forIn && /^[01]\./.test(window._.VERSION);
    // Preact's compat build stands in for React and reports the React version it imitates.
    // React itself lost these DOM methods in 0.14.
    const isCompat = () => window.React.unmountComponentAtNode && !/^0\./.test(window.React.version);
    // Bootstrap 3 and 4 are jQuery plugins, and a custom build may hold only one of them.
    const bsParts = ["tooltip", "alert", "modal", "dropdown", "collapse", "carousel", "button", "tab",
      "popover", "scrollspy", "affix"];
    const bootstrapVersion = () => {
      const b = window.bootstrap, fn = (window.jQuery && window.jQuery.fn) || {};
      for (const p of b ? Object.keys(b) : []) if (b[p] && b[p].VERSION) return b[p].VERSION;
      for (const p of bsParts) if (fn[p] && fn[p].Constructor && fn[p].Constructor.VERSION) return fn[p].Constructor.VERSION;
      return "";
    };
    const probes = [
      ["jQuery", () => window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery],
      ["jQuery UI", () => window.jQuery && window.jQuery.ui && window.jQuery.ui.version],
      ["jQuery Migrate", () => window.jQuery && window.jQuery.migrateVersion],
      ["AngularJS", () => window.angular && window.angular.version && window.angular.version.full],
      ["Vue.js", () => (window.Vue && window.Vue.version) || (window.__VUE__ && "detected")],
      ["React", () => window.React && !isCompat() && window.React.version],
      ["React DOM", () => window.ReactDOM && window.ReactDOM !== window.React && window.ReactDOM.version],
      ["Preact", () => window.preact && window.preact.version],
      ["Lodash", () => window._ && !isUnderscore() && window._.VERSION, "window._.VERSION"],
      ["Underscore.js", () => window._ && isUnderscore() && window._.VERSION, "window._.VERSION"],
      ["Moment.js", () => window.moment && window.moment.version],
      ["Axios", () => window.axios && window.axios.VERSION],
      ["D3.js", () => window.d3 && window.d3.version],
      ["Backbone.js", () => window.Backbone && window.Backbone.VERSION],
      ["Ember.js", () => window.Ember && window.Ember.VERSION],
      ["Handlebars.js", () => window.Handlebars && window.Handlebars.VERSION],
      ["Knockout", () => window.ko && window.ko.version],
      ["Modernizr", () => window.Modernizr && window.Modernizr._version],
      // CKEditor 5 fills window.CKEDITOR too, and has its own probe
      ["CKEditor", () => window.CKEDITOR && /^[0-4]\./.test(window.CKEDITOR.version) && window.CKEDITOR.version],
      ["CKEditor 5", () => window.CKEDITOR_VERSION || (window.CKEDITOR && !/^[0-4]\./.test(window.CKEDITOR.version) && window.CKEDITOR.version)],
      ["TinyMCE", () => { const t = window.tinymce || window.tinyMCE; return t && t.majorVersion && (t.majorVersion + "." + t.minorVersion); }],
      ["pendo", () => window.pendo && typeof window.pendo.VERSION === "string" && window.pendo.VERSION.split("_")[0]],
      ["jPlayer", () => { const j = window.jQuery && window.jQuery.jPlayer; return j && j.prototype && j.prototype.version && j.prototype.version.script; }],
      ["DOMPurify", () => window.DOMPurify && window.DOMPurify.version],
      ["Hammer.js", () => window.Hammer && window.Hammer.VERSION],
      ["Highcharts", () => window.Highcharts && window.Highcharts.version],
      ["Chart.js", () => window.Chart && window.Chart.version],
      ["Leaflet", () => window.L && window.L.version],
      ["three.js", () => window.THREE && window.THREE.REVISION],
      ["three.js", () => !window.THREE && /^\d+$/.test(String(window.__THREE__ || "")) && `0.${window.__THREE__}.0`],
      ["Swiper", () => window.Swiper && window.Swiper.version],
      ["Bootstrap", bootstrapVersion],
      ["Quill", () => window.Quill && window.Quill.version],
      ["MathJax", () => window.MathJax && (window.MathJax.version || (window.MathJax.Hub && window.MathJax.Hub.Browser && "2.x"))],
      ["Alpine.js", () => window.Alpine && window.Alpine.version],
      ["htmx", () => window.htmx && window.htmx.version],
      ["Socket.IO client", () => window.io && window.io.version],
      ["Sentry Browser SDK", () => window.Sentry && (window.Sentry.SDK_VERSION || (window.Sentry.getCurrentHub && "detected"))],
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
        !(window.next && window.next.version) && (window.__NEXT_DATA__.buildId ? "buildId " + window.__NEXT_DATA__.buildId : "detected")],
      ["Nuxt", () => window.__NUXT__ && "detected"],
      ["Stencil", () => window.__stencil_getAssetPath && "detected"],
      ["Stimulus", () => window.Stimulus && "detected"],
      ["Turbo", () => window.Turbo && "detected"],
      ["Preact", () => window.React && isCompat() && "detected", "window.React (Preact compat)"],
      ["core-js", () => { const s = window["__core-js_shared__"]; const v = s && s.versions; return v && v.length && v[v.length - 1].version; }, "window.__core-js_shared__"],
      ["Next.js", () => window.next && window.next.version, "window.next.version"],
      ["jQuery Mobile", () => window.jQuery && window.jQuery.mobile && window.jQuery.mobile.version],
      ["jQuery Validate", () => window.jQuery && window.jQuery.validator && window.jQuery.validator.methods && "detected"],
      ["Slick Carousel", () => window.jQuery && window.jQuery.fn && window.jQuery.fn.slick && "detected"],
      ["Popper.js", () => typeof window.Popper === "function" && "detected"],
      ["@popperjs/core", () => window.Popper && window.Popper.createPopper && "detected"],
      ["jspdf", () => window.jspdf && window.jspdf.jsPDF && window.jspdf.jsPDF.version],
      ["Materialize", () => window.M && window.M.toast && window.M.version],
      ["Chart.js", () => window.Chart && !window.Chart.version && window.Chart.defaults && "detected"],
      ["Socket.IO client", () => typeof window.io === "function" && !window.io.version && window.io.Manager && "detected"],
    ];
    for (const [name, fn, source] of probes) {
      try {
        const v = str(fn());
        if (v) add(name, isVer(v) ? v : "", source || "window." + name);
      } catch { /* a throwing getter must not stop the sweep */ }
    }

    // ---- 1b. retire.js's in-page reads, from the loaded database --------
    const norm = (n) => String(n).toLowerCase().replace(/[^a-z0-9]/g, "").replace(/js$/, "");
    const have = new Set(out.components.map((c) => norm(c.name) + "@" + c.version));
    for (const [name, exprs] of retireFuncs) {
      for (const src of exprs) {
        let v;
        try { v = str(readExpr(src)); } catch { continue; }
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
    // Not a second component: the page's own window (a plain "var VERSION" lands there), an object a
    // probe above already named (window._ is Lodash or Underscore), and further names for one object
    // (Swal, swal, SweetAlert), of which the longest says most.
    const probed = new Set();
    for (const [key] of String([...probes.map((p) => p[1]), ...retireFuncs]).matchAll(/[A-Za-z_$][\w$]*/g)) {
      try { if (window[key]) probed.add(window[key]); } catch { /* a throwing getter */ }
    }
    const reported = new Set(out.components.map((c) => c.version));
    const best = new Map();
    try {
      const own = [window, window.top, window.parent];
      for (const k of Object.getOwnPropertyNames(window)) {
        if (/^(webkit|moz|on|chrome)/i.test(k) || k === "default" || k === "exports") continue;
        // DOM and Web API surface: Element, HTMLDivElement, WebGLRenderingContext, ...
        if (/(Element|Event|Context|Observer|Error|Array|Buffer|Stream|Worker|Request|Response|Node|Document|Window|Promise|Proxy|Reflect|Intl|Atomics)$/.test(k)) continue;
        let o;
        try { o = window[k]; } catch { continue; }
        if (!o || (typeof o !== "object" && typeof o !== "function")) continue;
        if (own.includes(o) || isNative(o)) continue;
        for (const prop of ["version", "VERSION", "Version", "SDK_VERSION", "REVISION", "_version"]) {
          let v;
          try { v = o[prop]; } catch { continue; }
          if (isVer(v) && isDotted(v)) {
            const cur = best.get(o);
            if (!(probed.has(o) && (reported.has(String(v)) || o === window.React)) && (!cur || k.length > cur[0].length)) {
              best.set(o, [k, String(v), `window.${k}.${prop}`]);
            }
            break;
          }
        }
      }
    } catch { /* ignore */ }
    for (const row of best.values()) add(...row);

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
        // A bundled Vue app has no window.Vue, but its root element keeps the app.
        const app = el.__vue_app__, vm = el.__vue__;
        const vue = app ? app.version : vm && vm.$options && vm.$options._base && vm.$options._base.version;
        if (isVer(vue)) add("Vue.js", vue, app ? "root element __vue_app__" : "root element __vue__");
      }
      out.customElements = [...tags].slice(0, 200);
      if (tags.size) out.notes.push(`${tags.size} custom elements present (web components in use)`);
    } catch { /* ignore */ }

    // ---- 5. every resource the browser actually fetched ------------------
    // The real asset list, lazy chunks included. No crawling needed.
    try {
      // fetch/XHR entries are left out: timing does not say their method, and the
      // background fetches each URL again, so a POST would be replayed as a GET.
      // The background already sees the GET ones through webRequest.
      const res = performance.getEntriesByType("resource")
        .filter((r) => !/^(fetch|xmlhttprequest)$/.test(r.initiatorType) &&
                       (/script|link|other/.test(r.initiatorType) || /\.(m?js|css|json|map)(\?|$)/i.test(r.name)))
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
