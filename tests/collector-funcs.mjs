// retire.js "func" extractors: collector.js reads property paths as data and runs
// nothing from the database. Runs collector.js in a VM against a fake page.
import vm from "node:vm";
import fs from "node:fs";

const src = fs.readFileSync(new URL("../jsinv-ext/collector.js", import.meta.url), "utf8");
let passed = 0, failed = 0;
const check = (label, ok) => { console.log(`  ${ok ? "ok  " : "FAIL"}  ${label}`); ok ? passed++ : failed++; };

// Expressions copied from retire.js's jsrepository (all the non-path shapes it ships).
const FUNCS = [
  ["jquery", ["(window.jQuery || window.$ || window.$jq || window.$j).fn.jquery", "require('jquery').fn.jquery"]],
  ["tinyMCE", ["tinyMCE.majorVersion + '.'+ tinyMCE.minorVersion"]],
  ["dojo", ["dojo.version.toString()"]],
  ["@angular/core", ["document.querySelector('[ng-version]').getAttribute('ng-version')",
                     "window.getAllAngularRootElements()[0].getAttribute(['ng-version'])"]],
  ["ExtJS", ["Ext && Ext.versions && Ext.versions.extjs.version", "Ext && Ext.version"]],
  ["pendo", ["pendo.VERSION.split('_')[0]"]],
  ["threejs", ["__THREE__ ? '0.'+__THREE__+'.0' : undefined"]],
  ["jPlayer", ["new jQuery.jPlayer().version.script"]],
  ["react", ["require('react').version"]],
  ["axios", ["axios && axios.VERSION"]],
  ["evil", ["alert('x')", "constructor.constructor('return 1')()", "location.assign('https://x.tld')",
            "window.alert", "jsinvTestLib.VERSION + alert(1)"]],
  ["jsinvtestlib", ["jsinvTestLib.VERSION"]],
  ["altlib", ["window.missingLib.version || window.altLib.versions[1]"]],
];

const posts = [];
let called = 0;
const page = {
  jQuery: { fn: { jquery: "1.8.3" } },
  tinyMCE: { majorVersion: "4", minorVersion: "1.2" },
  dojo: { version: { toString() { return "1.4.1"; } } },
  Ext: { versions: { extjs: { version: "6.0.0" } } },
  pendo: { VERSION: "2.15.17_prod" },
  __THREE__: "120",
  jsinvTestLib: { VERSION: "1.2.3" },
  _: { VERSION: "4.17.20", chain() {} },
  altLib: { versions: ["0.1.0", "2.0.0"] },
  getAllAngularRootElements() { called++; return []; },
  alert() { called++; },
  location: { href: "https://app.test/", assign() { called++; } },
  document: {
    title: "t",
    querySelector: (s) => s === "[ng-version]" ? { getAttribute: () => "12.1.0" } : null,
    querySelectorAll: () => [],
  },
  performance: { getEntriesByType: () => [] },
  setTimeout() {}, setInterval() {},
};
let listener;
page.window = page;
page.addEventListener = (type, fn) => { if (type === "message") listener = fn; };
page.postMessage = (m) => posts.push(m);
vm.createContext(page);
vm.runInContext(src, page);
listener({ source: vm.runInContext("window", page), data: { __jsinv: true, kind: "funcs", funcs: FUNCS } });

const last = posts.filter((p) => p.kind === "runtime").pop();
const all = last ? last.data.components : [];
const norm = (n) => String(n).toLowerCase().replace(/[^a-z0-9]/g, "").replace(/js$/, "");
const found = (name, ver) => all.some((c) => norm(c.name) === norm(name) && c.version === ver);
const fromDb = (name) => all.find((c) => c.name === name && /retire\.js read/.test(c.source));
check("a property path from the database is read", fromDb("jsinvtestlib")?.version === "1.2.3");
check("|| takes the first path present, [n] indexes", fromDb("altlib")?.version === "2.0.0");
check("&& returns the last value when all are present", found("ExtJS", "6.0.0"));
for (const [name, ver] of [["TinyMCE", "4.1.2"], ["pendo", "2.15.17"], ["three.js", "0.120.0"],
                           ["Dojo", "1.4.1"], ["Angular", "12.1.0"]]) {
  check(`${name} ${ver}: expression needing more than a path is a jsinv probe`, found(name, ver));
}
check("window._ is Lodash only, not also a component named \"_\"", found("Lodash", "4.17.20") && !all.some((c) => c.name === "_"));

// window._ is Underscore or Lodash; the extension and the console script must both tell them apart.
const fn = () => {};
for (const file of ["../jsinv-ext/collector.js", "../jsinv-collect.js"]) {
  for (const [what, lib, name] of [
    ["Underscore 1.13.6", { VERSION: "1.13.6", chain: fn, pluck: fn }, "Underscore.js"],
    ["Lodash 4.17.21", { VERSION: "4.17.21", chain: fn, forIn: fn }, "Lodash"],
    ["Lodash 4.17.21 core build", { VERSION: "4.17.21", chain: fn }, "Lodash"],
    ["Lodash 1.3.1", { VERSION: "1.3.1", chain: fn, pluck: fn, forIn: fn }, "Lodash"],
  ]) {
    const sent = [];
    const w = { _: lib, location: page.location, document: page.document, performance: page.performance,
      setTimeout() {}, setInterval() {}, addEventListener() {}, postMessage: (m) => sent.push(m),
      copy() {}, console: { log() {}, table() {} } };
    w.window = w;
    vm.createContext(w);
    vm.runInContext(fs.readFileSync(new URL(file, import.meta.url), "utf8"), w);
    const names = (w.__jsinv || sent[0].data).components
      .filter((c) => /^(Lodash|Underscore\.js)$/.test(c.name) && c.version === lib.VERSION && c.source === "window._.VERSION")
      .map((c) => c.name);
    check(`${file.split("/").pop()}: ${what} is ${name}`, names.length === 1 && names[0] === name);
  }
}
// Pages that used to add a wrong or repeated row; each must give exactly these.
const ctor = (version) => Object.assign(function () {}, { VERSION: version });
const swal = { version: "11.14.2" };
const el = (o) => ({ tagName: "DIV", ...o });
for (const file of ["../jsinv-ext/collector.js", "../jsinv-collect.js"]) {
  for (const [what, globals, want, elements] of [
    ["a page's own \"var VERSION\" is no component", { VERSION: "1.4.2" }, []],
    ["three names for one object are one row", { swal, Swal: swal, Sweetalert2: swal }, ["Sweetalert2 11.14.2"]],
    ["two libraries on one version are two rows", { moment: { version: "2.0.0" }, Other: { version: "2.0.0" } }, ["Moment.js 2.0.0", "Other 2.0.0"]],
    ["CKEditor 5 is not also CKEditor 4", { CKEDITOR: { version: "43.2.0" }, CKEDITOR_VERSION: "43.2.0" }, ["CKEditor 5 43.2.0"]],
    ["CKEditor 4", { CKEDITOR: { version: "4.22.1" } }, ["CKEditor 4.22.1"]],
    ["Preact compat is not React", { React: { version: "18.3.1", unmountComponentAtNode: fn } }, ["Preact "]],
    ["React 18 and its odd ReactDOM version", { React: { version: "18.3.1" }, ReactDOM: { version: "18.3.1-next-f1338f8080-20240426" } },
      ["React 18.3.1", "React DOM 18.3.1-next-f1338f8080-20240426"]],
    ["Bootstrap 3 with only its modal", { jQuery: { fn: { jquery: "3.7.1", modal: { Constructor: ctor("3.4.1") } } } }, ["Bootstrap 3.4.1", "jQuery 3.7.1"]],
    ["a bundled Vue 3 app", {}, ["Vue.js 3.5.12"], [el({ __vue_app__: { version: "3.5.12" } })]],
    ["a bundled Vue 2 app", {}, ["Vue.js 2.7.16"], [el({ __vue__: { $options: { _base: { version: "2.7.16" } } } }), el({})]],
  ]) {
    const sent = [];
    const w = { ...globals, location: page.location, performance: page.performance,
      document: { title: "t", querySelector: () => null, querySelectorAll: (s) => (s === "*" && elements) || [] },
      setTimeout() {}, setInterval() {}, addEventListener() {}, postMessage: (m) => sent.push(m),
      copy() {}, console: { log() {}, table() {} } };
    w.window = w.self = w.top = w.parent = w;
    vm.createContext(w);
    vm.runInContext(fs.readFileSync(new URL(file, import.meta.url), "utf8"), w);
    const got = (w.__jsinv || sent[0].data).components.map((c) => `${c.name} ${c.version}`).sort();
    check(`${file.split("/").pop()}: ${what}`, JSON.stringify(got) === JSON.stringify([...want].sort()));
    if (JSON.stringify(got) !== JSON.stringify([...want].sort())) console.log("        got", got);
  }
}
// The console script is a hand-kept copy of the collector's probe list: it once fell 8 probes behind.
const probeList = (file) => fs.readFileSync(new URL(file, import.meta.url), "utf8")
  .match(/const probes = \[\n([\s\S]*?)\n\s*\];/)[1].replace(/\s+/g, "");
check("both collectors have the same probes", probeList("../jsinv-ext/collector.js") === probeList("../jsinv-collect.js"));
// Timing entries do not say their method: a listed POST would be requested again as a GET.
for (const file of ["../jsinv-ext/collector.js", "../jsinv-collect.js"]) {
  const sent = [];
  const entry = (name, initiatorType) => ({ name: `https://t.test/${name}`, initiatorType });
  const w = { location: page.location, document: { querySelector: () => null, querySelectorAll: () => [] },
    performance: { getEntriesByType: () => [entry("api/pay", "fetch"), entry("x.json", "xmlhttprequest"),
      entry("a.js", "script"), entry("b.css", "link"), entry("c.js", "other"), entry("i.png", "img")] },
    setTimeout() {}, setInterval() {}, addEventListener() {}, postMessage: (m) => sent.push(m),
    copy() {}, console: { log() {}, table() {} } };
  w.window = w.top = w.parent = w;
  vm.createContext(w);
  vm.runInContext(fs.readFileSync(new URL(file, import.meta.url), "utf8"), w);
  check(`${file.split("/").pop()}: fetch and XHR calls are not listed for re-requesting`,
    [...(w.__jsinv || sent[0].data).scripts].join() === "https://t.test/a.js,https://t.test/b.css,https://t.test/c.js");
}
check("jQuery is reported once", all.filter((c) => norm(c.name) === "jquery").length === 1);
check("nothing from the database runs: no calls, no new, no require", called === 0 && !fromDb("evil") && !fromDb("react") && !fromDb("jPlayer"));
check("a library absent from the page reports nothing", !all.some((c) => norm(c.name) === "axios"));
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
