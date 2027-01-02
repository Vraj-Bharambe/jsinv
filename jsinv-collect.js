/* =====================================================================
   jsinv-collect.js  -  paste into DevTools Console on the target page

   Reads component versions out of the LIVE page the way Wappalyzer does
   (runtime property reads, not file parsing), and dumps every resource the
   browser actually fetched - including lazily loaded chunks.

   Output is copied to your clipboard as JSON. Feed it to the CLI:

       jsinv.py --browser-json collected.json -u https://target.tld/

   The component list is merged as high-confidence findings, and every
   script URL becomes a seed, so the crawler goes straight to the files the
   app really loads instead of guessing.

   TIP: run it AFTER exercising the app (log in, open the admin page, the
   report builder, whatever loads extra chunks). Re-run and re-paste any
   time; results merge.
   ===================================================================== */
(() => {
  const out = { url: location.href, collected: new Date().toISOString(),
                components: [], scripts: [], customElements: [], notes: [] };
  const seen = new Set();
  const ALIAS = { "Hammer": "Hammer.js", "Slick": "Slick Carousel", "moment": "Moment.js" };
  const add = (rawName, version, source) => {
    const name = ALIAS[rawName] || rawName;
    const key = name + "@" + (version || "");
    if (seen.has(key)) return;
    seen.add(key);
    out.components.push({ name, version: version || "", source });
  };
  const str = v => (typeof v === "string" || typeof v === "number") ? String(v) : "";
  const isVer = v => /^\d+(\.\d+){0,3}([-+][\w.+-]+)?$/.test(String(v || ""));

  /* ---- 1. known globals: the exact reads Wappalyzer performs ---------- */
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
  // The same list as jsinv-ext/collector.js: change both (tests/collector-funcs.mjs compares them).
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
    try { const v = str(fn()); if (v) add(name, isVer(v) ? v : "", source || "window." + name); }
    catch (e) { /* ignore */ }
  }

  /* ---- 2. runtime version registries (Lit and friends) ---------------- */
  try {
    for (const k of Object.getOwnPropertyNames(window)) {
      if (!/Versions$/.test(k)) continue;
      const arr = window[k];
      if (Array.isArray(arr) && arr.length) {
        const base = k.replace(/Versions$/, "").replace(/(?!^)([A-Z])/g, "-$1").toLowerCase();
        arr.forEach(v => add(base, str(v), "window." + k));
      }
    }
  } catch (e) { /* ignore */ }

  /* ---- 3. generic sweep: any global exposing a version-looking prop --- */
  // Native constructors expose VERSION as an enum constant, and a bare integer is a counter.
  const isNative = (o) => typeof o === "function" && /\[native code\]/.test(Function.prototype.toString.call(o));
  const isDotted = (v) => /^\d+\.\d+/.test(String(v == null ? "" : v));
  // Not a second component: the page's own window (a plain "var VERSION" lands there), an object a
  // probe above already named (window._ is Lodash or Underscore), and further names for one object
  // (Swal, swal, SweetAlert), of which the longest says most.
  const probed = new Set();
  for (const [key] of String(probes.map((p) => p[1])).matchAll(/[A-Za-z_$][\w$]*/g)) {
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

  /* ---- 4. DOM-level markers ------------------------------------------ */
  try {
    const ng = document.querySelector("[ng-version]");
    if (ng) add("Angular", ng.getAttribute("ng-version"), "ng-version attribute");
    if (document.querySelector("[data-reactroot],[data-reactid]")) add("React", "", "DOM marker");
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
    document.querySelectorAll("*").forEach(el => {
      if (el.tagName.includes("-")) tags.add(el.tagName.toLowerCase());
      // A bundled Vue app has no window.Vue, but its root element keeps the app.
      const app = el.__vue_app__, vm = el.__vue__;
      const vue = app ? app.version : vm && vm.$options && vm.$options._base && vm.$options._base.version;
      if (isVer(vue)) add("Vue.js", vue, app ? "root element __vue_app__" : "root element __vue__");
    });
    out.customElements = [...tags].slice(0, 200);
    if (tags.size) out.notes.push(tags.size + " custom elements present (web components in use)");
  } catch (e) { /* ignore */ }

  /* ---- 5. every resource the browser actually fetched ----------------- */
  try {
    const res = performance.getEntriesByType("resource")
      // No fetch/XHR: timing does not say their method, and the CLI would replay a POST as a GET.
      .filter(r => !/^(fetch|xmlhttprequest)$/.test(r.initiatorType) &&
                   (/script|link|other/.test(r.initiatorType) || /\.(m?js|css|json|map)(\?|$)/i.test(r.name)))
      .map(r => r.name);
    const inline = [...document.querySelectorAll("script[src]")].map(s => s.src);
    out.scripts = [...new Set([...res, ...inline])].filter(u => typeof u === "string" && u);
  } catch (e) { /* ignore */ }

  const json = JSON.stringify(out, null, 2);
  console.log("%c[jsinv] %d components, %d resources",
              "color:#0a0;font-weight:bold", out.components.length, out.scripts.length);
  console.table(out.components);
  try { copy(json); console.log("[jsinv] JSON copied to clipboard - save as collected.json"); }
  catch (e) { console.log(json); }
  window.__jsinv = out;
  return out;
})();
