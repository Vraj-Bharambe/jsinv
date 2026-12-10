// retire.js "func" extractors, evaluated by collector.js without eval.
// Runs collector.js in a VM against a fake page and checks what it reports.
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
  ["evil", ["alert('x')", "constructor.constructor('return 1')()", "location.assign('https://x.tld')"]],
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
const got = Object.fromEntries((last ? last.data.components : [])
  .filter((c) => /retire\.js read/.test(c.source)).map((c) => [c.name, c.version]));
const all = last ? last.data.components : [];
check("jQuery and Dojo, already read by jsinv's own probes, are not reported twice",
  all.filter((c) => /^jquery$/i.test(c.name)).length === 1 && !got.jquery && !got.dojo);
const want = { tinyMCE: "4.1.2", "@angular/core": "12.1.0",
               ExtJS: "6.0.0", pendo: "2.15.17", threejs: "0.120.0" };
for (const [k, v] of Object.entries(want)) check(`${k} read as ${v} (got ${got[k] || "nothing"})`, got[k] === v);
check("new X(), require() and calls to page functions are not run", called === 0 && !got.jPlayer && !got.react && !got.evil);
check("a library absent from the page reports nothing", !got.axios);
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
