// tests/engine-parity.mjs - the three detection engines must agree exactly:
// Python (jsinv_core.py: CLI), JavaScript (jsinv-ext: browser) and Java
// (burp/: the Montoya Burp extension). Same input, same findings, same line
// and column, same evidence; same version ordering; same logout-link verdict.
//
//   node tests/engine-parity.mjs
//
// JSINV_PY picks the Python; JSINV_JAR the Java jar (default burp/build/libs/
// jsinv-montoya.jar). Without a jar the Java column is skipped and says so;
// CI builds the jar first, so there it always runs.

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const det = await import(pathToFileURL(path.join(REPO, "jsinv-ext", "detect.js")).href);
const { RetireDB } = await import(pathToFileURL(path.join(REPO, "jsinv-ext", "vulndb.js")).href);
const { toCycloneDx } = await import(pathToFileURL(path.join(REPO, "jsinv-ext", "export.js")).href);
const { SELFTEST } = await import(pathToFileURL(path.join(REPO, "jsinv-ext", "rules.js")).href);

// ---------------------------------------------------------------- the corpus
const cases = SELFTEST.map((t) => ({ mode: t.mode, input: t.input, path: "https://t.example/a.js" }));
// Everything at once, one per line: positions must agree deep into a file.
cases.push({ mode: "text", path: "https://t.example/vendor.js",
  input: SELFTEST.filter((t) => t.mode === "text").map((t) => t.input).join("\n;\n") });
cases.push({ mode: "text", path: "https://t.example/bundle.js", input: [
  "!function(){var webpackChunk=self.webpackChunk||[];__webpack_require__.p=\"/static/\";",
  '{"name":"react-dom","version":"16.13.1","license":"MIT"}',
  '/*! For license information please see main.js.LICENSE.txt */',
  "/**\n * @license React v16.13.1\n * react-dom.production.min.js\n */",
  'var Q={version:"2.6.14"};Q.__VUE__=1;Vue.js v2.6.14',
  '/*! Bootstrap v4.3.1 (https://getbootstrap.com/) */',
  "lodash core;\tq.VERSION=\"4.17.15\";",
  "// moment.js\nhooks.version = '2.29.1';",
  "import x from 'https://cdn.jsdelivr.net/npm/axios@0.21.1/dist/axios.min.js';",
  "/*! DOMPurify 2.0.8 | (c) Cure53 */ Ünïcode ✓ tail",
  "window.location.href = '/login?next=%2F';",
].join("\n") });
cases.push({ mode: "html", path: "https://t.example/", input:
  '<html><head><meta name="generator" content="WordPress 6.4.2"><meta name="Generator" content="Powered by Slider Revolution 5.4.8.1 - responsive"></head>'
  + '<body><app-root ng-version="15.2.9"></app-root><meta http-equiv="refresh" content="0; url=/portal"></body></html>' });
for (const u of ["https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js",
  "https://unpkg.com/vue@2.6.14/dist/vue.min.js", "https://t.example/js/select2-4.0.13.min.js?ver=5.8",
  "https://t.example/node_modules/@angular/core/fesm2015/core.js", "https://t.example/app.js?v=1.2.3"]) {
  cases.push({ mode: "url", input: u, path: "" });
}

// lodash.js 4.17.x: "var VERSION" sits 530 KB before "lodash.VERSION = VERSION".
const FAR_REF = cases.length;
cases.push({ mode: "text", path: "https://t.example/lodash.js", input: "var VERSION = '4.17.15';\n"
  + "/* filler */\n".repeat(45000) + "lodash.VERSION = VERSION;\narrayEach(['bind', 'bindKey'], f);" });

const versionPairs = [["1", "1.0"], ["2.0", "2.0.0"], ["2.29.10", "2.29.9"], ["1.0.0-beta", "1.0.0"],
  ["1.0.0-beta.2", "1.0.0-beta.10"], ["10.0", "9.9.9"], ["1.2.3", "1.2.3"], ["4.17.21", "4.17.4"],
  ["1.0.0-rc1", "1.0.0-RC1"], ["2", "10"], ["1.0a", "1.0"], ["", "0"], ["3.5.0", "3.5"],
  ["99999999999999999999.1", "99999999999999999998.9"], ["3.0.0-rc1", "3.0.0"],
  ["1.8.3-1", "1.8.3"], ["1.8.3+sha.5", "1.8.3"]];
// Agreement is not correctness: a pre-release sorts before its release, or an
// advisory "fixed in 3.0.0" misses a site on 3.0.0-rc1.
const expectedCmp = { "1.0.0-beta|1.0.0": -1, "3.0.0-rc1|3.0.0": -1, "1.0.0-beta.2|1.0.0-beta.10": -1, "2.0|2.0.0": 0,
  "1.8.3-1|1.8.3": -1, "1.8.3+sha.5|1.8.3": 0 };
const unsafeUrls = ["https://t.example/logout", "https://t.example/users/sign_out.json",
  "https://t.example/api/item/5/delete.json", "https://t.example/data/config.json",
  "https://t.example/js/delete.js", "https://logout.example/app.js", "https://t.example/x?action=logout",
  "https://t.example/removed-items", "https://t.example/oauth/revoke", "https://t.example/"];

// retire.js names drop the dot in ".js" (prototypejs); jsinv's names keep it.
const vuln = (below, cve) => ({ below, severity: "high", identifiers: { CVE: [cve], summary: cve } });
const RETIRE_DB = {
  prototypejs: { vulnerabilities: [vuln("1.7.4", "CVE-2020-27511")] },
  alpinejs: { vulnerabilities: [vuln("3.0.0", "CVE-TEST-ALPINE")] },
  nextjs: { vulnerabilities: [vuln("14.1.1", "CVE-TEST-NEXT")] },
  threejs: { vulnerabilities: [vuln("0.125.0", "CVE-TEST-THREE")] },
  angularjs: { vulnerabilities: [vuln("1.8.0", "CVE-TEST-ANGULARJS")] },
  "jquery-ui": { vulnerabilities: [vuln("1.13.0", "CVE-2021-41184")] },
  tinyMCE: { vulnerabilities: [{ below: "4.2.4", severity: "medium", identifiers: { summary: "xss", retid: "61" } },
    { below: "4.6.0", severity: "low", identifiers: { summary: "dos", issue: "1633" } }] },
  // the extractors jsinv used to skip: filecontentreplace, and SHA-1 of the file
  dojo: { vulnerabilities: [vuln("1.4.2", "CVE-TEST-DOJO")], extractors: {
    filecontentreplace: ["/dojo.version=\\{major:([0-9]+),minor:([0-9]+),patch:([0-9]+)/$1.$2.$3/"] } },
  // "(?:.|\r|\n)+" overflowed Java's regex stack on a large file (easyXDM's real pattern)
  easyXDM: { vulnerabilities: [vuln("2.4.20", "CVE-TEST-EASYXDM")], extractors: {
    filecontent: [" \\* easyXDM\n \\* http://easyxdm.net/(?:\r|\n|.)+version:\"(§§version§§)\""] } },
  "jquery-deparam": { vulnerabilities: [vuln("0.5.4", "CVE-TEST-DEPARAM")], extractors: {
    hashes: { "2a335785187cb7ddddcc55b6262b3b9929897609": "0.5.3",
      "093e8ffaeab3bb8ea08ed16ae16f41da6ab2d7fa": "0.5.2" } } },
  // one extractor, several copies; a vendor build is excluded; the name OSV uses is npmname
  twolib: { npmname: "two-lib-npm", vulnerabilities: [{ ...vuln("1.5.0", "CVE-TEST-TWO"), excludes: ["1.2.0-aem"] }], extractors: {
    filecontent: ["/\\*! TwoLib v(§§version§§)\n"], filename: ["twolib-(§§version§§)(.min)?\\.js"] } },
};
const retireScans = [["https://t.example/a.js", "x;dojo.version={major:1,minor:4,patch:1,flag:''}"],
  ["https://t.example/b.js", "deparam fixture \u00e9"], ["https://t.example/c.js", "nothing here"],
  ["https://t.example/d.js", " * easyXDM\n * http://easyxdm.net/\n" + "var a = 1;\n".repeat(30000) + 'version:"2.4.19"'],
  ["https://t.example/e.js", "/*! TwoLib v1.0.0\r\n */ x;\n/*! TwoLib v2.0.0\n */"],
  ["https://t.example/twolib-1.0.0.min.js", "y"], ["https://t.example/nottwolib-1.0.0.js.map", "y"],
  ["https://t.example/twolib-0123456789abcdef0123.js", "y"], ["https://t.example/crlf.js", "crlf fixture\r\n\r\n"]];
const scanKey = (f) => [String(f.component).toLowerCase(), f.version,
  f.method === "retire:hash" ? f.evidence : f.method];
const retireQueries = [["Prototype.js", "1.7.3"], ["Alpine.js", "2.8.0"], ["Next.js", "13.0.0"],
  ["three.js", "0.120.0"], ["jQuery UI", "1.12.1"], ["Angular", "1.5.0"], ["AngularJS", "1.5.0"],
  ["Prototype.js", "1.7.4"], ["two-lib-npm", "1.2.0"], ["twolib", "1.2.0-aem"], ["TinyMCE", "4.0.20"]];

// The SBOM: same rows in, same document out. Rows as rows_to_json/getInventory give them.
const sbomVuln = (o) => ({ severity: "", cve: "", summary: "", below: "", info: "", source: "", id: "", ...o });
const sbomRow = (component, version, methods, vulns = [], locations = [
  { file: "https://t.example/a.js", line: 3, col: 9, evidence: "x", method: methods[0] }]) =>
  ({ component, version, confidence: "high", methods, locations, vulns });
const SBOM_ROWS = [
  sbomRow("jQuery", "1.12.4", ["banner"], [
    sbomVuln({ severity: "medium", cve: "CVE-2020-11022, CVE-2020-11023", summary: "XSS", below: "3.5.0",
      info: "https://github.com/advisories/GHSA-gxr4-xjj5-5px2", source: "osv+retire" }),
    sbomVuln({ id: "GHSA-xxxx", info: "javascript:alert(1)", source: "osv" })]),
  sbomRow("Angular", "15.2.9", ["ng-version"]),
  sbomRow("@scope/pkg", "1.0.0+build.5", ["pkg@version"]),
  sbomRow("left-pad", "1.3.0", ["cdn-pkg@ver"]),
  sbomRow("left-pad", "", ["map:node_modules"], [], [{ file: "app.js.map", line: 0, col: 0, evidence: "", method: "map:node_modules" }]),
  sbomRow("xlsx", "0.18.5", ["signature"]),
  sbomRow("WordPress", "6.4.2", ["meta-generator"]),           // not an npm package: no purl
  sbomRow("some-banner", "2.0", ["banner"]),                   // a guess: no purl
  sbomRow("constructor", "1.0", ["banner"]),                   // an Object.prototype key is not a known name
  sbomRow("jQuery", "1.2 <b>\u00e9", ["meta-generator"]),      // hostile version: no purl
  sbomRow("asset:main.js", "5.8", ["?ver="]),
];
const SBOM_PURLS = ["pkg:npm/jquery@1.12.4", "pkg:npm/%40angular/core@15.2.9", "pkg:npm/%40scope/pkg@1.0.0%2Bbuild.5",
  "pkg:npm/left-pad@1.3.0", "pkg:npm/left-pad", "pkg:npm/xlsx@0.18.5", null, null, null, null, null];
/** Key order and the two values that differ on every run do not count. */
const sbomKey = (bom) => {
  const sorted = (v) => (Array.isArray(v) ? v.map(sorted) : v && typeof v === "object"
    ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, sorted(v[k])])) : v);
  const { serialNumber, ...rest } = bom;
  const { timestamp, ...metadata } = rest.metadata;
  return JSON.stringify(sorted({ ...rest, metadata,
    stamped: /^urn:uuid:[0-9a-f-]{36}$/.test(serialNumber) && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(timestamp) }));
};

// ---------------------------------------------------------------- run each engine
const pick = (f) => [f.component, f.version, f.file, f.line, f.col, f.evidence, f.method, f.confidence];

const js = {
  found: cases.map((c) => (c.mode === "html" ? det.detectHtmlExtras(c.input, c.path)
    : c.mode === "url" ? det.detectPath(c.input) : det.detect(c.input, c.path)).map(pick)),
  cmp: versionPairs.map(([a, b]) => det.verCmp(a, b)),
  retire: (() => {
    const db = new RetireDB(RETIRE_DB);
    return retireQueries.map(([c, v]) => db.vulnsFor(c, v).map((x) => x.cve || x.id));
  })(),
  scans: retireScans.map(([u, b]) => new RetireDB(RETIRE_DB).scan(u, b).map(scanKey)),
  sbom: toCycloneDx(SBOM_ROWS, "https://t.example"),
};

const PY = process.env.JSINV_PY || (process.platform === "win32" ? "python" : "python3");
const py = spawnSync(PY, ["-c", `
import json, sys
sys.path.insert(0, sys.argv[1])
import os, tempfile
import jsinv_core as core
req = json.load(sys.stdin)
fd, tmp = tempfile.mkstemp(suffix=".json")
with os.fdopen(fd, "w") as f:
    json.dump(req["retire_db"], f)
retire = core.RetireDB(tmp)
os.remove(tmp)
def run(c):
    if c["mode"] == "html": return core.detect_html_extras(c["input"], c["path"])
    if c["mode"] == "url": return core.detect_path(c["input"])
    return core.detect(c["input"], c["path"])
keys = ["component", "version", "file", "line", "col", "evidence", "method", "confidence"]
print(json.dumps({
    "found": [[[f[k] for k in keys] for f in run(c)] for c in req["cases"]],
    "cmp": [core.ver_cmp(a, b) for a, b in req["pairs"]],
    "unsafe": [core.is_unsafe_url(u) for u in req["urls"]],
    "retire": [[v["cve"] or v["id"] for v in retire.vulns_for(c, v)] for c, v in req["retire_queries"]],
    "scans": [[[f["component"].lower(), f["version"], f["evidence"] if f["method"] == "retire:hash" else f["method"]] for f in retire.scan(u, b)] for u, b in req["retire_scans"]],
    "sbom": core.cyclonedx(req["sbom_rows"], "https://t.example"),
}))
`, REPO], { input: JSON.stringify({ cases, pairs: versionPairs, urls: unsafeUrls,
  retire_db: RETIRE_DB, retire_queries: retireQueries, retire_scans: retireScans, sbom_rows: SBOM_ROWS }), encoding: "utf8" });
if (py.status !== 0) {
  console.log(`python failed (${PY}): ${py.error || py.stderr}`);
  process.exit(1);
}
const pyOut = JSON.parse(py.stdout);

const JAR = process.env.JSINV_JAR || path.join(REPO, "burp", "build", "libs", "jsinv-montoya.jar");
let java = null;
if (fs.existsSync(JAR)) {
  const call = (req) => {
    const r = spawnSync("java", ["-cp", JAR, "jsinv.engine.ParityCli"], { input: JSON.stringify(req), encoding: "utf8" });
    if (r.status !== 0) {
      console.log(`java failed: ${r.error || r.stderr}`);
      process.exit(1);
    }
    return JSON.parse(r.stdout);
  };
  java = {
    found: call({ op: "detect", cases }).found.map((fs_) => fs_.map(pick)),
    cmp: call({ op: "versions", pairs: versionPairs }).cmp,
    unsafe: call({ op: "unsafe", urls: unsafeUrls }).unsafe,
    retire: call({ op: "retire", db: RETIRE_DB, queries: retireQueries }).found.map((vs) => vs.map((x) => x.cve || x.id)),
    scans: call({ op: "retire", db: RETIRE_DB, queries: [], scans: retireScans }).scanned.map((fs_) => fs_.map(scanKey)),
    sbom: call({ op: "sbom", target: "https://t.example", rows: SBOM_ROWS }).sbom,
  };
} else {
  console.log(`skip  java engine: ${path.relative(REPO, JAR)} not built (cd burp && gradle jar)`);
}

// ---------------------------------------------------------------- compare
let passed = 0, failed = 0;
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const check = (name, ok, detail) => {
  if (ok) passed++;
  else { failed++; console.log(`FAIL ${name}\n${detail}`); }
};
cases.forEach((c, i) => {
  const label = `${c.mode} case ${i} (${c.input.slice(0, 40).replace(/\s+/g, " ")})`;
  check(`${label}: js = python`, same(js.found[i], pyOut.found[i]),
    `  py: ${JSON.stringify(pyOut.found[i])}\n  js: ${JSON.stringify(js.found[i])}`);
  if (java) check(`${label}: java = python`, same(java.found[i], pyOut.found[i]),
    `  py:   ${JSON.stringify(pyOut.found[i])}\n  java: ${JSON.stringify(java.found[i])}`);
});
versionPairs.forEach(([a, b], i) => {
  check(`ver_cmp(${a}, ${b}): js = python`, js.cmp[i] === pyOut.cmp[i], `  py ${pyOut.cmp[i]} js ${js.cmp[i]}`);
  if (java) check(`ver_cmp(${a}, ${b}): java = python`, java.cmp[i] === pyOut.cmp[i], `  py ${pyOut.cmp[i]} java ${java.cmp[i]}`);
  const want = expectedCmp[`${a}|${b}`];
  if (want !== undefined) check(`ver_cmp(${a}, ${b}) is ${want}`, pyOut.cmp[i] === want, `  got ${pyOut.cmp[i]}`);
});
if (java) unsafeUrls.forEach((u, i) => check(`is_unsafe_url(${u}): java = python`,
  java.unsafe[i] === pyOut.unsafe[i], `  py ${pyOut.unsafe[i]} java ${java.unsafe[i]}`));
retireQueries.forEach(([c, v], i) => {
  check(`retire ${c} ${v}: js = python`, same(js.retire[i], pyOut.retire[i]), `  py ${pyOut.retire[i]} js ${js.retire[i]}`);
  if (java) check(`retire ${c} ${v}: java = python`, same(java.retire[i], pyOut.retire[i]), `  py ${pyOut.retire[i]} java ${java.retire[i]}`);
});
// A name that does not match retire.js's key shows the library with no CVEs at all.
check("Prototype.js 1.7.3 gets its retire.js CVE", same(pyOut.retire[0], ["CVE-2020-27511"]), `  got ${pyOut.retire[0]}`);
check("Alpine.js, Next.js and three.js resolve", pyOut.retire.slice(1, 4).every((x) => x.length === 1), `  got ${JSON.stringify(pyOut.retire.slice(1, 4))}`);
retireScans.forEach(([u], i) => {
  check(`retire scan ${u}: js = python`, same(js.scans[i], pyOut.scans[i]), `  py ${JSON.stringify(pyOut.scans[i])} js ${JSON.stringify(js.scans[i])}`);
  if (java) check(`retire scan ${u}: java = python`, same(java.scans[i], pyOut.scans[i]), `  py ${JSON.stringify(pyOut.scans[i])} java ${JSON.stringify(java.scans[i])}`);
});
check("filecontentreplace builds 1.4.1 from three groups", same(pyOut.scans[0], [["dojo", "1.4.1", "retire:content"]]), `  got ${JSON.stringify(pyOut.scans[0])}`);
check("an advisory with no CVE or GHSA is named by its retire.js number or issue", same(pyOut.retire.at(-1), ["retire.js #61", "issue #1633"]), `  got ${JSON.stringify(pyOut.retire.at(-1))}`);
check("a 300 KB easyXDM file is found (Java used to overflow)", same(pyOut.scans[3], [["easyxdm", "2.4.19", "retire:content"]]), `  got ${JSON.stringify(pyOut.scans[3])}`);
check("a file is identified by its SHA-1", same(pyOut.scans[1], [["jquery-deparam", "0.5.3", "sha1=2a335785187cb7ddddcc55b6262b3b9929897609"]]), `  got ${JSON.stringify(pyOut.scans[1])}`);
check("the SHA-1 is of the file as served, Windows line ends included", same(pyOut.scans[8], [["jquery-deparam", "0.5.2", "sha1=093e8ffaeab3bb8ea08ed16ae16f41da6ab2d7fa"]]), `  got ${JSON.stringify(pyOut.scans[8])}`);
check("both copies in one file, Windows line ends too", same(pyOut.scans[4].map((x) => x[1]), ["1.0.0", "2.0.0"]), `  got ${JSON.stringify(pyOut.scans[4])}`);
check("a file name must match whole, and a hash is no version", same(pyOut.scans.slice(5, 8).map((x) => x.length), [1, 0, 0]), `  got ${JSON.stringify(pyOut.scans.slice(5))}`);
check("npmname finds the entry; an excluded build is not flagged", same(pyOut.retire.slice(8, 10), [["CVE-TEST-TWO"], []]), `  got ${JSON.stringify(pyOut.retire.slice(8, 10))}`);
check("Angular is not matched to AngularJS", same(pyOut.retire[5], []) && pyOut.retire[6].length === 1, `  got ${pyOut.retire[5]} / ${pyOut.retire[6]}`);
check("SBOM: js = python", sbomKey(js.sbom) === sbomKey(pyOut.sbom), `  py ${sbomKey(pyOut.sbom)}\n  js ${sbomKey(js.sbom)}`);
if (java) check("SBOM: java = python", sbomKey(java.sbom) === sbomKey(pyOut.sbom), `  py   ${sbomKey(pyOut.sbom)}\n  java ${sbomKey(java.sbom)}`);
check("SBOM purls: only where the npm name is known", same(pyOut.sbom.components.map((c) => c.purl ?? null), SBOM_PURLS),
  `  got ${JSON.stringify(pyOut.sbom.components.map((c) => c.purl ?? null))}`);
check("SBOM: one entry per CVE, advisory links are http only", same(pyOut.sbom.vulnerabilities.map((v) => [v.id, !!v.advisories]),
  [["CVE-2020-11022", true], ["CVE-2020-11023", true], ["GHSA-xxxx", false]]), `  got ${JSON.stringify(pyOut.sbom.vulnerabilities)}`);
// The corpus must actually exercise the engines, or agreement proves nothing.
const total = pyOut.found.reduce((n, f) => n + f.length, 0);
check("a version variable 600 KB before its use is resolved",
  pyOut.found[FAR_REF].some((f) => f[0] === "Lodash" && f[1] === "4.17.15"), `  got ${JSON.stringify(pyOut.found[FAR_REF])}`);
check("a 999-style fixed-in version is left blank",
  det.makeVuln("low", "", "", { below: "2.999.999" }).below === "" && det.makeVuln("low", "", "", { below: "3.4.1" }).below === "3.4.1", "");
check("corpus produces findings", total > 60, `  only ${total} findings`);
check("2.0 equals 2.0.0 everywhere", pyOut.cmp[1] === 0, `  python says ${pyOut.cmp[1]}`);

console.log(`${passed} passed, ${failed} failed (${java ? "python, javascript, java" : "python, javascript"}; ${total} findings compared)`);
process.exit(failed ? 1 : 0);
