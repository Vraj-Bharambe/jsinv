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
  const isVer = v => /^\d+(\.\d+){0,3}([-+][\w.]+)?$/.test(String(v || ""));

  /* ---- 1. known globals: the exact reads Wappalyzer performs ---------- */
  // Underscore and Lodash both live at window._ and both set VERSION. Underscore never
  // passed 1.x and never had forIn, which every full Lodash build has.
  // shortcut: Lodash 0.x/1.x "underscore" builds read as Underscore; tell them apart if one turns up.
  const isUnderscore = () => !window._.forIn && /^[01]\./.test(window._.VERSION);
  const probes = [
    ["jQuery",            () => window.jQuery && window.jQuery.fn && window.jQuery.fn.jquery],
    ["jQuery UI",         () => window.jQuery && window.jQuery.ui && window.jQuery.ui.version],
    ["AngularJS",         () => window.angular && window.angular.version && window.angular.version.full],
    ["Vue.js",            () => (window.Vue && window.Vue.version) || (window.__VUE__ && "detected")],
    ["React",             () => window.React && window.React.version],
    ["React DOM",         () => window.ReactDOM && window.ReactDOM.version],
    ["Preact",            () => window.preact && window.preact.version],
    ["Lodash",            () => window._ && !isUnderscore() && window._.VERSION, "window._.VERSION"],
    ["Underscore.js",     () => window._ && isUnderscore() && window._.VERSION, "window._.VERSION"],
    ["Moment.js",         () => window.moment && window.moment.version],
    ["Axios",             () => window.axios && (window.axios.VERSION || (window.axios.defaults && window.axios.VERSION))],
    ["D3.js",             () => window.d3 && window.d3.version],
    ["Backbone.js",       () => window.Backbone && window.Backbone.VERSION],
    ["Ember.js",          () => window.Ember && window.Ember.VERSION],
    ["Handlebars.js",     () => window.Handlebars && window.Handlebars.VERSION],
    ["Knockout",          () => window.ko && window.ko.version],
    ["Modernizr",         () => window.Modernizr && window.Modernizr._version],
    ["CKEditor",          () => window.CKEDITOR && window.CKEDITOR.version],
    ["CKEditor 5",        () => window.CKEDITOR_VERSION],
    ["TinyMCE",           () => window.tinymce && (window.tinymce.majorVersion + "." + window.tinymce.minorVersion)],
    ["DOMPurify",         () => window.DOMPurify && window.DOMPurify.version],
    ["Hammer.js",         () => window.Hammer && window.Hammer.VERSION],
    ["Highcharts",        () => window.Highcharts && window.Highcharts.version],
    ["Chart.js",          () => window.Chart && (window.Chart.version || (window.Chart.defaults && "2.x"))],
    ["Leaflet",           () => window.L && window.L.version],
    ["three.js",          () => window.THREE && window.THREE.REVISION],
    ["Swiper",            () => window.Swiper && window.Swiper.version],
    ["Bootstrap",         () => (window.bootstrap && window.bootstrap.Tooltip && window.bootstrap.Tooltip.VERSION) || (window.jQuery && window.jQuery.fn && window.jQuery.fn.tooltip && window.jQuery.fn.tooltip.Constructor && window.jQuery.fn.tooltip.Constructor.VERSION)],
    ["Quill",             () => window.Quill && window.Quill.version],
    ["MathJax",           () => window.MathJax && (window.MathJax.version || (window.MathJax.Hub && window.MathJax.Hub.Browser && "2.x"))],
    ["Alpine.js",         () => window.Alpine && window.Alpine.version],
    ["htmx",              () => window.htmx && window.htmx.version],
    ["Socket.IO client",  () => window.io && (window.io.version || (window.io.protocol && "protocol " + window.io.protocol))],
    ["Sentry",            () => window.Sentry && (window.Sentry.SDK_VERSION || (window.Sentry.getCurrentHub && "detected"))],
    ["Firebase",          () => window.firebase && window.firebase.SDK_VERSION],
    ["Polymer",           () => window.Polymer && window.Polymer.version],
    ["Prototype.js",      () => window.Prototype && window.Prototype.Version],
    ["MooTools",          () => window.MooTools && window.MooTools.version],
    ["Dojo",              () => window.dojo && window.dojo.version && String(window.dojo.version)],
    ["Ext JS",            () => window.Ext && window.Ext.versions && window.Ext.versions.extjs && String(window.Ext.versions.extjs)],
    ["RequireJS",         () => window.requirejs && window.requirejs.version],
    ["crypto-js",         () => window.CryptoJS && window.CryptoJS.version],
    ["Stimulus",          () => window.Stimulus && "detected"],
    ["Turbo",             () => window.Turbo && "detected"],
    ["Next.js",           () => window.__NEXT_DATA__ && (window.__NEXT_DATA__.buildId ? "buildId " + window.__NEXT_DATA__.buildId : "detected")],
    ["Nuxt",              () => window.__NUXT__ && "detected"],
    ["Stencil",           () => window.__stencil_getAssetPath && "detected"],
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
  try {
    for (const k of Object.getOwnPropertyNames(window)) {
      if (/^(webkit|moz|on|chrome)/i.test(k)) continue;
      let o;
      try { o = window[k]; } catch (e) { continue; }
      if (!o || (typeof o !== "object" && typeof o !== "function")) continue;
      for (const prop of ["version", "VERSION", "Version", "SDK_VERSION", "REVISION", "_version"]) {
        let v;
        try { v = o[prop]; } catch (e) { continue; }
        if (isVer(v)) { add(k, String(v), "window." + k + "." + prop); break; }
      }
    }
  } catch (e) { /* ignore */ }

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
    });
    out.customElements = [...tags].slice(0, 200);
    if (tags.size) out.notes.push(tags.size + " custom elements present (web components in use)");
  } catch (e) { /* ignore */ }

  /* ---- 5. every resource the browser actually fetched ----------------- */
  try {
    const res = performance.getEntriesByType("resource")
      .filter(r => /script|link|fetch|xmlhttprequest|other/.test(r.initiatorType) ||
                   /\.(m?js|css|json|map)(\?|$)/i.test(r.name))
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
