// GENERATED FILE - DO NOT EDIT BY HAND.
//
// Emitted by gen_js_rules.py from jsinv_core.py (core version 3.0.5).
// jsinv_core.py is the single source of truth for detection; this file is a
// mechanical projection of its tables into JavaScript. Editing it by hand
// recreates the exact drift bug this generator exists to prevent: the Burp
// extension once had hand-copied tables that fell to 49 signatures against the
// CLI's 79, and silently under-reported on the same target.
//
// To change detection: edit jsinv_core.py, then run
//     python3 gen_js_rules.py && node jsinv-ext/selftest.js

export const CORE_VERSION = "3.0.5";

// [component, pattern] - pattern has ONE version capture group. Matched case-insensitively.
export const SIGNATURES = [
  ["jQuery", "\\bjQuery\\.fn\\.jquery\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["jQuery", "/\\*!?\\s*jQuery\\s+v([0-9][\\w.\\-]*)"],
  ["jQuery", "\\bjquery\\s*:\\s*[\"\\']([0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']"],
  ["jQuery UI", "jQuery UI\\s*[-@]?\\s*v?([0-9][\\w.\\-]*)"],
  ["jQuery UI", "\\$\\.ui\\s*=\\s*\\{\\s*version\\s*:\\s*[\"\\']([0-9][\\w.\\-]*)"],
  ["jQuery Migrate", "jQuery Migrate\\s*[-@]?\\s*v?([0-9][\\w.\\-]*)"],
  ["jQuery Validate", "jQuery Validation Plugin\\s*[-v]*\\s*([0-9][\\w.\\-]*)"],
  ["jQuery File Upload", "jQuery File Upload Plugin[\\s\\S]{0,40}?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["jQuery", "\\.fn\\s*=\\s*[\\w$]+\\.prototype\\s*=\\s*\\{\\s*jquery\\s*:\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))"],
  ["jQuery UI", "\\.extend\\(\\s*[\\w$]+\\.ui\\s*,\\s*\\{\\s*version\\s*:\\s*[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']"],
  ["jQuery UI", "[\\w$]+\\.ui\\.version\\s*=\\s*[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']"],
  ["jQuery UI", "[\\w$]+\\.ui\\s*=\\s*\\{\\s*version\\s*:\\s*[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']"],
  ["Ember.js", "[\"\\']ember/version[\"\\'][^{]{0,80}\\{[^}]{0,40}?\\.default\\s*=\\s*[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']"],
  ["Dojo", "\\.version\\s*=\\s*\\{\\s*major\\s*:\\s*([0-9]+)\\s*,\\s*minor\\s*:\\s*([0-9]+)\\s*,\\s*patch\\s*:\\s*([0-9]+)\\s*,\\s*flag\\s*:"],
  ["Handlebars.js", "\\b([\\w$]+)\\.HandlebarsEnvironment\\s*=\\s*[\\w$]+\\s*;[\\s\\S]{0,400}?\\b\\1\\.VERSION\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))"],
  ["DOMPurify", "\\b([\\w$]+)\\.version\\s*=\\s*[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']\\s*[,;]\\s*\\1\\.removed\\s*="],
  ["Axios", "\\b([\\w$]+)\\.VERSION\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))\\s*,[\\s\\S]{0,200}?\\b\\1\\.AxiosError\\s*="],
  ["Axios", "\\baxios\\.VERSION\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))"],
  ["Lodash", "\\.VERSION\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))\\s*[,;][\\s\\S]{0,200}?[\"\\']bind[\"\\',\\s]+bindKey"],
  ["ua-parser-js", "\\b([\\w$]+)\\.VERSION\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))\\s*[,;]\\s*\\1\\.BROWSER\\s*="],
  ["highlight.js", "\\.safeMode\\s*=[\\s\\S]{0,300}?\\.versionString\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))"],
  ["zrender", "\\b([\\w$]+)\\.showDebugDirtyRect\\s*=[\\s\\S]{0,3000}?\\b\\1\\.version\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))"],
  ["CKEditor 5", "\\.CKEDITOR_VERSION\\s*=\\s*(?:[\"\\'](?<v>[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\']|(?<ref>[A-Za-z_$][\\w$]*))"],
  ["Bootstrap", "Bootstrap\\s+v([0-9][\\w.\\-]*)"],
  ["AngularJS", "full\\s*:\\s*[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\'][^}]{0,80}(?:major|codeName)"],
  ["AngularJS", "AngularJS\\s+v([0-9][\\w.\\-]*)"],
  ["Angular", "\\bng-version=[\"\\']([0-9][\\w.\\-]*)"],
  ["Angular", "@angular/core[\"\\'][^}]{0,120}?[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+)[\"\\']"],
  ["React", "@license\\s+React\\s+v?([0-9][\\w.\\-]*)"],
  ["React", "reactVersion\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["React DOM", "react-dom[\"\\'][^}]{0,80}?[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+)[\"\\']"],
  ["Vue.js", "Vue\\.js\\s+v([0-9][\\w.\\-]*)"],
  ["Vue.js", "\\bversion\\s*[:=]\\s*[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+)[\"\\'][^;]{0,120}?__VUE"],
  ["Preact", "preact@([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Svelte", "svelte/internal[\"\\'][\\s\\S]{0,120}?VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Nuxt", "__NUXT__[^;]{0,60}?version\\s*:\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Polymer", "POLYMER_VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["lit-html", "lit-html/(?:development/)?lit-html\\.js[\\s\\S]{0,200}?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Ember.js", "Ember\\.VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Backbone.js", "Backbone\\.VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Knockout", "\\bko\\.version\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Dojo", "dojo\\.version\\s*=\\s*\\{[^}]{0,120}?major\\s*:\\s*([0-9]+)"],
  ["Ext JS", "Ext\\.versions[\\s\\S]{0,120}?[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+)[\"\\']"],
  ["Prototype.js", "Prototype\\s*=\\s*\\{\\s*Version\\s*:\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["MooTools", "MooTools\\s*=\\s*\\{[^}]{0,80}version\\s*:\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Alpine.js", "Alpine[\\s\\S]{0,80}?version\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["htmx", "htmx[\\s\\S]{0,80}?version\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Lodash", "lodash[^\\n]{0,400}?(?:^|[^.\\w])(?:[A-Za-z$_]\\w{0,3}\\.)?VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Lodash", "@license\\s+Lodash\\s+v?([0-9][\\w.\\-]*)"],
  ["Underscore.js", "(?:^|[^.\\w])(?:[A-Za-z$_]\\w{0,3}\\.)?VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\'][^\\n]{0,300}?underscore"],
  ["Moment.js", "hooks\\.version\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Moment.js", "moment\\.version\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Moment.js", "\\._d\\s*=\\s*new\\s+Date\\([\\w$]+\\([\\w$]+\\)\\)\\s*\\}\\)\\s*,\\s*[\\w$]{1,3}\\.version\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Axios", "axios/([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Axios", "(?:^|[^.\\w])(?:[A-Za-z$_]\\w{0,3}\\.)?VERSION\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\'][^\\n]{0,200}?axios"],
  ["core-js", "core-js[@/]([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Babel polyfill", "@babel/polyfill[\\s\\S]{0,120}?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["RequireJS", "\\brequirejs\\.version\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Modernizr", "Modernizr[\\s\\S]{0,120}?_version\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Handlebars.js", "Handlebars\\.VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["DataTables", "DataTables\\s+([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["DataTables", "sVersion\\s*:\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Select2", "Select2\\s+([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Swiper", "Swiper\\s+([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Slick Carousel", "\\bSlick\\s+v?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Owl Carousel", "Owl Carousel\\s+v?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["toastr", "\\btoastr\\s*[-@]?\\s*v([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Bootstrap Datepicker", "bootstrap-datepicker\\s+v?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Font Awesome", "Font\\s*Awesome\\s+(?:Free|Pro)?\\s*([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Hammer.js", "Hammer\\.JS\\s*[-@]?\\s*v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"],
  ["Hammer.js", "Hammer\\.VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Hammer.js", "\\bHammer\\b[^\\n]{0,300}?(?:^|[^.\\w])(?:[A-Za-z$_]\\w{0,3}\\.)?VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Popper.js", "popper\\.js[\\s\\S]{0,120}?version\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["CKEditor", "CKEDITOR\\.version\\s*=\\s*[\"\\']([0-9][\\w.\\- ]*)[\"\\']"],
  ["CKEditor 5", "ckeditor5[\\s\\S]{0,200}?[\"\\']version[\"\\']\\s*:\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["TinyMCE", "majorVersion\\s*:\\s*[\"\\']([0-9]+)[\"\\']\\s*,\\s*minorVersion\\s*:\\s*[\"\\']([\\w.]+)[\"\\']"],
  ["Quill", "Quill[\\s\\S]{0,80}?version\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Video.js", "videojs\\.VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["PDF.js", "pdfjsVersion\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["MathJax", "MathJax[\\s\\S]{0,80}?version\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["D3.js", "/\\*!?\\s*d3[\\s\\S]{0,40}?v([0-9][\\w.\\-]*)"],
  ["D3.js", "\\bversion\\s*=\\s*[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+)[\"\\'][\\s\\S]{0,120}?d3\\."],
  ["Chart.js", "Chart\\.js\\s+v?([0-9][\\w.\\-]*)"],
  ["Highcharts", "Highcharts(?:\\s+JS)?\\s+v([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Highcharts", "product\\s*:\\s*[\"\\']Highcharts[\"\\']\\s*,\\s*version\\s*:\\s*[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["ApexCharts", "ApexCharts[\\s\\S]{0,60}?v?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Leaflet", "/\\*\\s*@preserve[\\s\\S]{0,60}?Leaflet\\s+([0-9][\\w.\\-]*)"],
  ["Leaflet", "\\bversion\\s*[:=]\\s*[\"\\']([0-9]+\\.[0-9]+[\\w.\\-]*)[\"\\'][\\s\\S]{0,80}?Leaflet"],
  ["three.js", "REVISION\\s*=\\s*[\"\\']([0-9]{2,3}[a-z]?)[\"\\']"],
  ["DOMPurify", "DOMPurify\\.version\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["DOMPurify", "(?:^|[^.\\w])(?:[A-Za-z$_]\\w{0,3}\\.)?VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\'][^\\n]{0,200}?DOMPurify"],
  ["crypto-js", "CryptoJS[\\s\\S]{0,120}?version\\s*[:=]\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["jsrsasign", "jsrsasign[\\s\\S]{0,80}?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["sm-crypto", "sm-crypto[\\s\\S]{0,80}?([0-9]+\\.[0-9]+\\.[0-9]+)"],
  ["Sentry Browser SDK", "(?:^|[^.\\w])(?:[A-Za-z$_]\\w{0,3}\\.)?SDK_VERSION\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']"],
  ["Socket.IO client", "socket\\.io-client[\\s\\S]{0,200}?[\"\\']([0-9]+\\.[0-9]+\\.[0-9]+)[\"\\']"],
];

// Internal brands that survive minification. These identify a component with
// confidence but usually carry NO version, because production builds tree-shake
// the version registration (Lit is the canonical case).
export const MARKERS = [
  ["lit-html", "_\\$litType\\$|_\\$litDirective\\$|_\\$litStatic\\$|<!--\\?lit\\$"],
  ["lit-element", "_\\$litElement\\$|litElementPolyfillSupport|litElementHydrateSupport"],
  ["@lit/reactive-element", "reactiveElementPolyfillSupport|litPropertyMetadata"],
  ["Lit SSR", "<!--lit-part|<!--/lit-part"],
  ["Stencil", "__stencil_|stencil-hydrate|__stencil_getAssetPath"],
  ["Preact", "__PREACT_DEVTOOLS__|preact/hooks"],
  ["SolidJS", "_\\$createComponent|solid-js/web"],
  ["Svelte", "__svelte_meta|\\$\\$invalidate"],
  ["styled-components", "__styled-components__|sc-component-id"],
  ["Emotion", "__EMOTION_|data-emotion"],
  ["Web Components polyfill", "webcomponents-(?:bundle|loader|ce|sd)"],
  ["Alpine.js", "__x_|Alpine\\.start\\("],
  ["Firebase", "firebaseio\\.com|firebase-app\\.js|__FIREBASE_DEFAULTS__"],
  ["Stripe.js", "js\\.stripe\\.com"],
  ["reCAPTCHA", "google\\.com/recaptcha"],
  ["Cloudflare Turnstile", "challenges\\.cloudflare\\.com/turnstile"],
];

// Weakest tier: the technology is present, no version available.
export const PRESENCE = [
  ["webpack (bundler)", "webpackChunk|__webpack_require__|webpackJsonp"],
  ["Vite (bundler)", "/@vite/client|__vite__|vite/modulepreload-polyfill"],
  ["Next.js", "__NEXT_DATA__|/_next/static/"],
  ["Nuxt", "__NUXT__|/_nuxt/"],
  ["Angular", "ng-version=|platformBrowserDynamic"],
  ["React", "__REACT_DEVTOOLS_GLOBAL_HOOK__|react-dom\\.production"],
  ["Vue.js", "__VUE_DEVTOOLS_GLOBAL_HOOK__|__VUE__"],
  ["jQuery", "jQuery\\.fn|\\$\\.fn\\.jquery"],
  ["Sentry", "sentry-cdn|@sentry/browser"],
  ["WordPress", "/wp-content/|/wp-includes/"],
  ["Drupal", "Drupal\\.settings|/sites/default/files/"],
  ["SharePoint", "_spPageContextInfo|/_layouts/15/"],
  ["ASP.NET WebForms", "__VIEWSTATE|__doPostBack"],
];

export const RE = {
  RE_PKG_JSON: { src: "\\{[^{}]{0,200}?\"name\"\\s*:\\s*\"(@?[\\w.\\-/]{1,80})\"[^{}]{0,400}?\"version\"\\s*:\\s*\"([0-9][\\w.\\-+]{0,40})\"", flags: "s" },
  RE_PKG_JSON_REV: { src: "\\{[^{}]{0,200}?\"version\"\\s*:\\s*\"([0-9][\\w.\\-+]{0,40})\"[^{}]{0,400}?\"name\"\\s*:\\s*\"(@?[\\w.\\-/]{1,80})\"", flags: "s" },
  RE_BANNER: { src: "(?:/\\*!?\\**|\\*|//|@license|@preserve)\\s*(?:@license\\s+)?([A-Za-z][A-Za-z0-9 ._\\-]{1,40}?)(?:\\.js)?\\s+[-@ ]?\\s*v(?:ersion)?[\\s.:]*([0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?:[-+][\\w.]{1,20})?)", flags: "i" },
  RE_BANNER_BARE: { src: "(?:/\\*[!*]|^[ \\t]*\\*|//!?)[ \\t]*([A-Z][A-Za-z0-9._\\-]{1,30}(?:[ \\t][A-Z][A-Za-z0-9._\\-]{1,20}){0,3})[ \\t]+v?([0-9]{1,3}\\.[0-9]+\\.[0-9]+(?:[-+][\\w.]{1,20})?)\\b", flags: "m" },
  RE_REGISTRY: { src: "(?:globalThis|window|self|[\\w$]{1,3})\\s*[.\\[]\\s*[\"\\']?([A-Za-z_$][\\w$]{1,40}?)Versions[\"\\']?[^;\\n]{0,300}?\\.push\\(\\s*[\"\\']([0-9]+\\.[0-9]+(?:\\.[0-9]+)?[\\w.\\-]*)[\"\\']", flags: "" },
  RE_GLOBAL_VERSION: { src: "\\b([A-Z][A-Za-z0-9_]{2,24})\\.(?:version|VERSION)\\s*=\\s*[\"\\']([0-9][\\w.\\-]*)[\"\\']", flags: "" },
  RE_NPM_AT: { src: "(?:^|[\\s\"\\'/(])((?:@[\\w.\\-]+/)?[\\w.\\-]{2,40})@([0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?:[-+][\\w.]{1,20})?)\\b", flags: "" },
  RE_NODE_MODULES: { src: "node_modules[\\\\/]+((?:@[\\w.\\-]+[\\\\/]+)?[\\w.\\-]+)", flags: "" },
  RE_CDNJS: { src: "/ajax/libs/([\\w.\\-]+)/([0-9][\\w.\\-]*)/", flags: "i" },
  RE_FILENAME_VER: { src: "/([A-Za-z][\\w.\\-]{1,40}?)[-._]v?([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)(?:\\.min)?(?:\\.m?js|\\.css)(?:$|\\?)", flags: "i" },
  RE_QS_VER: { src: "[?&](?:ver|version|v)=([0-9][\\w.\\-]{1,30})", flags: "" },
  RE_SOURCEMAP: { src: "//[#@]\\s*sourceMappingURL\\s*=\\s*(\\S+)", flags: "" },
  RE_META_GEN: { src: "<meta[^>]*name\\s*=\\s*[\"\\']generator[\"\\'][^>]*content\\s*=\\s*[\"\\']([^\"\\']+)", flags: "i" },
  RE_NG_VERSION: { src: "\\bng-version\\s*=\\s*[\"\\']([0-9][^\"\\']*)", flags: "i" },
  VER_SUFFIX_JUNK: { src: "[.\\-_](?:min|slim|dev|prod|esm|umd|cjs|js|css|map|pack|bundle|module)$", flags: "i" },
  RE_META_REFRESH: { src: "<meta[^>]+http-equiv\\s*=\\s*[\"\\']?refresh[\"\\']?[^>]*content\\s*=\\s*[\"\\']?\\s*[0-9.]*\\s*;?\\s*url\\s*=\\s*([^\"\\'>\\s]+)", flags: "i" },
  RE_META_REFRESH_REV: { src: "<meta[^>]+content\\s*=\\s*[\"\\']?\\s*[0-9.]*\\s*;?\\s*url\\s*=\\s*([^\"\\'>\\s]+)[^>]*http-equiv\\s*=\\s*[\"\\']?refresh", flags: "i" },
  RE_JS_REDIRECT: { src: "(?:window|top|self|parent|document)?\\.?location(?:\\.href|\\.pathname)?\\s*=\\s*[\"\\']([^\"\\']{1,500})[\"\\']", flags: "i" },
  RE_JS_REDIRECT_CALL: { src: "location\\s*\\.\\s*(?:replace|assign)\\s*\\(\\s*[\"\\']([^\"\\']{1,500})[\"\\']", flags: "i" },
};

export const GENERIC_NAME_BLOCKLIST = new Set(["adapted", "all", "and", "as", "author", "available", "based", "build", "built", "chrome", "compiled", "contributors", "copyright", "copyright(c)", "date", "derived", "edge", "firefox", "for", "foundation", "from", "generated", "http", "https", "ie", "in", "inc", "includes", "license", "licensed", "llc", "ltd", "modified", "msie", "node", "note", "only", "opera", "original", "part", "permission", "portions", "powered", "prior", "provided", "redistribution", "released", "reserved", "rights", "safari", "see", "since", "software", "source", "the", "this", "under", "updated", "use", "using", "version", "warranty", "with"]);
export const CANONICAL = {"hammer": "Hammer.js", "hammerjs": "Hammer.js", "slick": "Slick Carousel", "jquery": "jQuery", "jquery ui": "jQuery UI", "jquery migrate": "jQuery Migrate", "jquery ui dialog": "jQuery UI Dialog", "jquery ui autocomplete": "jQuery UI Autocomplete", "jquery ui tooltip": "jQuery UI Tooltip", "lodash": "Lodash", "underscore": "Underscore.js", "moment": "Moment.js", "handlebars": "Handlebars.js", "backbone": "Backbone.js", "ember": "Ember.js", "dompurify": "DOMPurify", "bootstrap": "Bootstrap", "angularjs": "AngularJS", "vue": "Vue.js", "d3": "D3.js", "three": "three.js", "react": "React", "react-dom": "React DOM", "ckeditor": "CKEditor", "tinymce": "TinyMCE", "select2": "Select2", "swiper": "Swiper", "leaflet": "Leaflet", "datatables": "DataTables", "modernizr": "Modernizr", "knockout": "Knockout", "lithtml": "lit-html", "litelement": "lit-element", "polymer": "Polymer", "preact": "Preact", "stencil": "Stencil", "solid-js": "SolidJS", "prototype": "Prototype.js", "mootools": "MooTools", "requirejs": "RequireJS", "chart": "Chart.js", "video": "Video.js", "popper": "Popper.js"};
export const REGISTRY_NAMES = {"litHtml": "lit-html", "litElement": "lit-element", "reactiveElement": "@lit/reactive-element"};
export const NPM_NAMES = {"jquery": "jquery", "jquery ui": "jquery-ui", "jquery migrate": "jquery-migrate", "lodash": "lodash", "underscore.js": "underscore", "moment.js": "moment", "hammer.js": "hammerjs", "dompurify": "dompurify", "bootstrap": "bootstrap", "angularjs": "angular", "angular": "@angular/core", "react": "react", "react dom": "react-dom", "vue.js": "vue", "preact": "preact", "backbone.js": "backbone", "handlebars.js": "handlebars", "ember.js": "ember-source", "knockout": "knockout", "d3.js": "d3", "chart.js": "chart.js", "highcharts": "highcharts", "apexcharts": "apexcharts", "leaflet": "leaflet", "three.js": "three", "axios": "axios", "core-js": "core-js", "select2": "select2", "swiper": "swiper", "slick carousel": "slick-carousel", "owl carousel": "owl.carousel", "toastr": "toastr", "datatables": "datatables.net", "ckeditor": "ckeditor4", "ckeditor 5": "ckeditor5", "tinymce": "tinymce", "quill": "quill", "video.js": "video.js", "pdf.js": "pdfjs-dist", "mathjax": "mathjax", "lit-html": "lit-html", "lit-element": "lit-element", "@lit/reactive-element": "@lit/reactive-element", "polymer": "@polymer/polymer", "socket.io client": "socket.io-client", "crypto-js": "crypto-js", "jsrsasign": "jsrsasign", "sm-crypto": "sm-crypto", "popper.js": "popper.js", "modernizr": "modernizr", "requirejs": "requirejs", "prototype.js": "prototypejs", "mootools": "mootools", "sentry browser sdk": "@sentry/browser", "font awesome": "font-awesome", "next.js": "next", "nuxt": "nuxt", "svelte": "svelte", "solidjs": "solid-js", "stencil": "@stencil/core", "styled-components": "styled-components", "emotion": "@emotion/react", "alpine.js": "alpinejs", "htmx": "htmx.org", "jquery validate": "jquery-validation", "jquery file upload": "blueimp-file-upload", "bootstrap datepicker": "bootstrap-datepicker", "nextjs": "next", "threejs": "three", "highlightjs": "highlight.js", "jquery.datatables": "datatables.net", "jquery-ui-dialog": "jquery-ui", "jquery-ui-tooltip": "jquery-ui", "jquery-ui-autocomplete": "jquery-ui", "froala": "froala-editor", "mustache.js": "mustache"};

export const SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5};
export const SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info", "": "-"};
export const SEVERITY_ALIASES = {"critical": "critical", "crit": "critical", "high": "high", "important": "high", "severe": "high", "medium": "medium", "moderate": "medium", "mod": "medium", "low": "low", "minor": "low", "info": "info", "informational": "info", "none": "info", "negligible": "info"};

// The same regression fixtures the Python suite uses. Every case is a bug that was
// found and fixed; a failure here is a real regression, not a style nit.
export const SELFTEST = [{"label": "highcharts doc comment", "input": "/** @license Highcharts JS v7.0.0 (2018-12-11) */\n * hooks in the {@link Highcharts.dateFormats} hook.\n *\n * Since v6.0.5, all dates", "mode": "text", "expect": [["Highcharts", "7.0.0"]], "forbid": [["Highcharts", "6.0.5"], ["Since", "6.0.5"]]}, {"label": "highcharts minified", "input": "{product:\"Highcharts\",version:\"7.0.0\",deg2rad:2*Math.PI/360}", "mode": "text", "expect": [["Highcharts", "7.0.0"]], "forbid": []}, {"label": "prose in comments", "input": "// Safari 5.1.7 (at least) returns percentage\n * As of version 1.2, Angular ships\n// Chrome 46.0.2464.0: x", "mode": "text", "expect": [], "forbid": [["Safari", "5.1.7"], ["As of", "1.2"], ["Chrome", "46.0.2464"]]}, {"label": "jquery banner", "input": "/*! jQuery v3.4.1 | (c) JS Foundation */", "mode": "text", "expect": [["jQuery", "3.4.1"]], "forbid": []}, {"label": "jquery property", "input": "jQuery.fn.jquery=\"1.12.4\";", "mode": "text", "expect": [["jQuery", "1.12.4"]], "forbid": []}, {"label": "hammer banner", "input": "/*! Hammer.JS - v2.0.8 - 2016-04-23 */", "mode": "text", "expect": [["Hammer.js", "2.0.8"]], "forbid": []}, {"label": "hammer minified", "input": "var Hammer=function(){var t;return q.VERSION=\"2.0.8\",q}();", "mode": "text", "expect": [["Hammer.js", "2.0.8"]], "forbid": []}, {"label": "lodash lowercase", "input": "lodash stuff; var version='4.17.15';", "mode": "text", "expect": [["Lodash", "4.17.15"]], "forbid": []}, {"label": "lodash minified", "input": "lodash stuff; q.VERSION=\"4.17.15\";", "mode": "text", "expect": [["Lodash", "4.17.15"]], "forbid": []}, {"label": "moment minified", "input": "ce(\"x\",function(e,t,n){n._d=new Date(D(e))}),c.version=\"2.24.0\",e=bt,c.fn=mn,", "mode": "text", "expect": [["Moment.js", "2.24.0"]], "forbid": []}, {"label": "no cross-library bleed", "input": "require(\"lodash\");CKEDITOR.version=\"4.5.11\";", "mode": "text", "expect": [["CKEditor", "4.5.11"]], "forbid": [["Lodash", "4.5.11"]]}, {"label": "lit dev registry", "input": "(globalThis.litHtmlVersions??=[]).push(\"2.8.0\");", "mode": "text", "expect": [["lit-html", "2.8.0"]], "forbid": []}, {"label": "lit transpiled registry", "input": "((t=globalThis.litHtmlVersions)!==null&&t!==void 0?t:globalThis.litHtmlVersions=[]).push(\"2.7.5\");", "mode": "text", "expect": [["lit-html", "2.7.5"]], "forbid": []}, {"label": "lit 1.x window registry", "input": "(window.litHtmlVersions||(window.litHtmlVersions=[])).push(\"1.4.1\");", "mode": "text", "expect": [["lit-html", "1.4.1"]], "forbid": []}, {"label": "lit-element registry", "input": "(globalThis.litElementVersions??=[]).push(\"3.3.3\");", "mode": "text", "expect": [["lit-element", "3.3.3"]], "forbid": []}, {"label": "reactive-element registry", "input": "(globalThis.reactiveElementVersions??=[]).push(\"1.6.3\");", "mode": "text", "expect": [["@lit/reactive-element", "1.6.3"]], "forbid": []}, {"label": "lit production markers", "input": "const h=(t,i)=>({_$litType$:1,strings:t});r._$litElement$=!0;const e=t.reactiveElementPolyfillSupport;", "mode": "text", "expect": [["lit-html", ""], ["lit-element", ""], ["@lit/reactive-element", ""]], "forbid": []}, {"label": "no statement bleed", "input": "e.apiVersions&&e.apiVersions.push(\"v2\");\nself.cacheVersions.push(\"20240101\");", "mode": "text", "expect": [], "forbid": [["api", "20240101"], ["cache", "20240101"]]}, {"label": "package.json forward", "input": "{\"name\":\"@corp/sdk\",\"version\":\"1.4.2\"}", "mode": "text", "expect": [["@corp/sdk", "1.4.2"]], "forbid": []}, {"label": "package.json reversed", "input": "{\"version\":\"1.4.2\",\"name\":\"@corp/sdk\"}", "mode": "text", "expect": [["@corp/sdk", "1.4.2"]], "forbid": []}, {"label": "generator powered by", "input": "<meta name=\"generator\" content=\"Powered by Slider Revolution 5.4.8.1 - responsive slider\">", "mode": "html", "expect": [["Slider Revolution", "5.4.8.1"]], "forbid": [["Powered", "5.4.8.1"]]}, {"label": "generator plain", "input": "<meta name=\"generator\" content=\"WordPress 6.4.2\">", "mode": "html", "expect": [["WordPress", "6.4.2"]], "forbid": []}, {"label": "generator suffix", "input": "<meta name=\"generator\" content=\"Elementor 3.18.3; features: e_font_icon_svg\">", "mode": "html", "expect": [["Elementor", "3.18.3"]], "forbid": []}, {"label": "generator ver:", "input": "<meta name=\"generator\" content=\"WPML ver:4.6.8 stt:1;2,4\">", "mode": "html", "expect": [["WPML", "4.6.8"]], "forbid": []}, {"label": "bare banner", "input": "/*!\n * Slick 1.8.1\n */", "mode": "text", "expect": [["Slick Carousel", "1.8.1"]], "forbid": []}, {"label": "no date false positive", "input": "/*! built 2016.04.23 by someone */", "mode": "text", "expect": [], "forbid": [["built", "2016.04.23"]]}, {"label": "no copyright false positive", "input": "/*\n * Copyright 2019 1.2.3 Foundation\n */", "mode": "text", "expect": [], "forbid": [["Copyright", "1.2.3"]]}, {"label": "no cross-line bleed", "input": "/*! jQuery v1.12.4 */\nHammer.VERSION=\"2.0.7\";\nvar version='4.17.15';//lodash", "mode": "text", "expect": [["jQuery", "1.12.4"], ["Hammer.js", "2.0.7"]], "forbid": [["Hammer.js", "4.17.15"]]}, {"label": "global version", "input": "Polymer.version=\"3.4.1\";", "mode": "text", "expect": [["Polymer", "3.4.1"]], "forbid": []}, {"label": "angular attr", "input": "<body ng-version=\"15.2.9\">", "mode": "text", "expect": [["Angular", "15.2.9"]], "forbid": []}, {"label": "moment", "input": "hooks.version=\"2.24.0\";", "mode": "text", "expect": [["Moment.js", "2.24.0"]], "forbid": []}, {"label": "dompurify", "input": "DOMPurify.version=\"2.0.7\";", "mode": "text", "expect": [["DOMPurify", "2.0.7"]], "forbid": []}, {"label": "min: jQuery via variable", "input": "var b=\"3.4.1\",w=function(e,t){return new w.fn.init(e,t)};w.fn=w.prototype={jquery:b,constructor:w}", "mode": "text", "expect": [["jQuery", "3.4.1"]], "forbid": []}, {"label": "min: jQuery UI", "input": "t.ui=t.ui||{},t.extend(t.ui,{version:\"1.11.4\",keyCode:{BACKSPACE:8}})", "mode": "text", "expect": [["jQuery UI", "1.11.4"]], "forbid": []}, {"label": "min: Ember module", "input": "e(\"ember/version\",[\"exports\"],function(e){e.default=\"3.2.1\"})", "mode": "text", "expect": [["Ember.js", "3.2.1"]], "forbid": []}, {"label": "min: Dojo", "input": "c.version={major:1,minor:8,patch:5,flag:\"\",revision:NaN}", "mode": "text", "expect": [["Dojo", "1.8.5"]], "forbid": []}, {"label": "min: Handlebars", "input": "e.HandlebarsEnvironment=s;var n=r(5),a=i(r(6));e.VERSION=\"4.0.13\";e.COMPILER_REVISION=7", "mode": "text", "expect": [["Handlebars.js", "4.0.13"]], "forbid": []}, {"label": "min: DOMPurify", "input": "if(o.version=\"2.3.8\",o.removed=[],!n||!n.document)return o", "mode": "text", "expect": [["DOMPurify", "2.3.8"]], "forbid": []}, {"label": "min: Axios via variable", "input": "var Ht=\"1.19.0\",Wt=je.isFunction;dn.Axios=cn,dn.VERSION=Ht,dn.toFormData=Xe,dn.AxiosError=He", "mode": "text", "expect": [["Axios", "1.19.0"]], "forbid": []}, {"label": "min: Lodash via variable", "input": "var w,b=\"3.10.0\",x=1;Nn.sample=Yr,Nn.VERSION=b,Pn(\"bind bindKey curry\".split(\" \"),f)", "mode": "text", "expect": [["Lodash", "3.10.0"]], "forbid": []}, {"label": "min: ua-parser-js", "input": "return this},Gi.VERSION=\"2.0.9\",Gi.BROWSER=_i([h,g,k,m])", "mode": "text", "expect": [["ua-parser-js", "2.0.9"]], "forbid": []}, {"label": "min: highlight.js", "input": "e.debugMode=()=>{o=!1},e.safeMode=()=>{o=!0},e.versionString=\"10.4.0\";", "mode": "text", "expect": [["highlight.js", "10.4.0"]], "forbid": []}, {"label": "min: zrender", "input": "t.showDebugDirtyRect=function(t,e){return e},t.util=$,t.version=\"5.2.0\"", "mode": "text", "expect": [["zrender", "5.2.0"]], "forbid": []}, {"label": "min: CKEditor 5 via variable", "input": "const i=\"34.0.0\",r=i,n=window;if(n.CKEDITOR_VERSION)throw 1;n.CKEDITOR_VERSION=i", "mode": "text", "expect": [["CKEditor 5", "34.0.0"]], "forbid": []}, {"label": "min: variable takes the nearest earlier value", "input": "var b=\"1.0.0\";function f(){var b=\"3.5.0\",w=1;w.fn=w.prototype={jquery:b}}", "mode": "text", "expect": [["jQuery", "3.5.0"]], "forbid": [["jQuery", "1.0.0"]]}, {"label": "handlebars", "input": "Handlebars.VERSION=\"4.0.11\";", "mode": "text", "expect": [["Handlebars.js", "4.0.11"]], "forbid": []}, {"label": "bootstrap banner", "input": "/*! Bootstrap v4.3.1 (https://getbootstrap.com/) */", "mode": "text", "expect": [["Bootstrap", "4.3.1"]], "forbid": []}, {"label": "cdnjs path", "input": "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js", "mode": "url", "expect": [["jQuery", "3.4.1"]], "forbid": []}, {"label": "filename version", "input": "https://t.tld/vendor/hammer-2.0.8.min.js", "mode": "url", "expect": [["Hammer.js", "2.0.8"]], "forbid": []}, {"label": "unpkg pkg@ver", "input": "https://unpkg.com/lit-html@2.8.0/lit-html.js", "mode": "url", "expect": [["lit-html", "2.8.0"]], "forbid": []}, {"label": "unbundled node_modules", "input": "https://t.tld/node_modules/lit-html/lit-html.js", "mode": "url", "expect": [["lit-html", ""]], "forbid": []}, {"label": "query ver", "input": "https://t.tld/assets/app.css?ver=2.3.1", "mode": "url", "expect": [["asset:app.css", "2.3.1"]], "forbid": []}, {"label": "two versions, one file", "input": "jQuery.fn.jquery=\"3.7.1\";x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;x;jQuery.fn.jquery=\"1.12.4\";", "mode": "text", "expect": [["jQuery", "3.7.1"], ["jQuery", "1.12.4"]], "forbid": []}, {"label": "two banners, one file", "input": "/*! jQuery v1.7.2 */\nvar a=1;\n/*! jQuery v3.7.1 */", "mode": "text", "expect": [["jQuery", "1.7.2"], ["jQuery", "3.7.1"]], "forbid": []}];
export const REDIRECT_SELFTEST = [{"label": "meta refresh", "input": "<meta http-equiv=\"refresh\" content=\"0; url=/portal/home\">", "expect": ["/portal/home"]}, {"label": "meta refresh no quotes", "input": "<meta http-equiv=refresh content=0;url=/app/dashboard>", "expect": ["/app/dashboard"]}, {"label": "meta refresh reversed", "input": "<meta content=\"3; url=https://sso.idp.tld/login\" http-equiv=\"refresh\">", "expect": ["https://sso.idp.tld/login"]}, {"label": "js location assign", "input": "window.location = \"/auth/callback?code=1\";", "expect": ["/auth/callback?code=1"]}, {"label": "js location.href", "input": "if(!t){document.location.href=\"https://app.tld/v2/start\";}", "expect": ["https://app.tld/v2/start"]}, {"label": "js location.replace", "input": "location.replace(\"/session/expired\");", "expect": ["/session/expired"]}, {"label": "js top.location", "input": "top.location=\"/sso/begin\";", "expect": ["/sso/begin"]}, {"label": "no redirect in plain js", "input": "var x={a:1};console.log(x);", "expect": []}];
export const SEVERITY_SELFTEST = [{"label": "retire low/med/high", "input": "high", "expect": "High"}, {"label": "GHSA MODERATE", "input": "MODERATE", "expect": "Medium"}, {"label": "GHSA CRITICAL", "input": "CRITICAL", "expect": "Critical"}, {"label": "snyk critical", "input": "critical", "expect": "Critical"}, {"label": "cvss 9.1 numeric", "input": "9.1", "expect": "Critical"}, {"label": "cvss 7.5 numeric", "input": "7.5", "expect": "High"}, {"label": "cvss 5.3 numeric", "input": "5.3", "expect": "Medium"}, {"label": "cvss 3.1 numeric", "input": "3.1", "expect": "Low"}, {"label": "unknown stays blank", "input": "", "expect": "-"}, {"label": "cvss vector 9.8", "input": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "expect": "Critical"}, {"label": "cvss vector 7.4", "input": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", "expect": "High"}, {"label": "cvss vector 6.1 scope", "input": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "expect": "Medium"}, {"label": "cvss vector 3.3", "input": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "expect": "Low"}, {"label": "cvss garbage ignored", "input": "AV:X/AC:ZZ", "expect": "-"}];
