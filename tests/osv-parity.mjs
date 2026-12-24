// tests/osv-parity.mjs - the CLI/Burp (jsinv_core.py) and the browser extension
// (jsinv-ext/vulndb.js) and the Montoya Burp extension (burp/, Java) each parse OSV
// records. Same records in, same findings out.
//
// Covers: introduced/fixed ranges, last_affected, a version list with no range,
// CVSS-only severity, a non-npm record under an npm name, two affected entries in
// one record, a prerelease, and a display name that maps to an npm name.
//
//   node tests/osv-parity.mjs   (JSINV_PY: the Python; JSINV_JAR: the Java jar, skipped if not built)

import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { OsvDB } = await import(pathToFileURL(path.join(REPO, "jsinv-ext", "vulndb.js")).href);

const npm = (name, ranges, versions) => ({ package: { name, ecosystem: "npm" }, ranges, versions });
const range = (...events) => [{ type: "SEMVER", events }];
const RECORDS = [
  { id: "GHSA-lodash", aliases: ["CVE-2021-23337", "GHSA-x"], summary: "Command injection",
    details: "long text ".repeat(100), database_specific: { severity: "HIGH" },
    affected: [npm("lodash", range({ introduced: "0" }, { fixed: "4.17.21" }))] },
  { id: "GHSA-jquery", aliases: ["CVE-2020-11022"], summary: "XSS in htmlPrefilter",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N" }],
    affected: [npm("jquery", range({ introduced: "1.2" }, { fixed: "3.5.0" }))] },
  { id: "GHSA-moment", aliases: [], summary: "ReDoS", database_specific: { severity: "MODERATE" },
    affected: [npm("moment", range({ introduced: "2.0.0" }, { last_affected: "2.29.1" }))] },
  { id: "PYSEC-lodash", summary: "not npm", database_specific: { severity: "CRITICAL" },
    affected: [{ package: { name: "lodash", ecosystem: "PyPI" },
                 ranges: range({ introduced: "0" })}] },
  { id: "GHSA-purify", summary: "listed versions only", database_specific: { severity: "LOW" },
    affected: [npm("dompurify", undefined, ["2.0.0", "2.0.1"])] },
  // last_affected compared as strings once put 2.29.10 below 2.29.9
  { id: "GHSA-last", aliases: ["CVE-2022-31129"], summary: "last_affected two digits",
    database_specific: { severity: "HIGH" },
    affected: [npm("moment", range({ introduced: "2.18.0" }, { last_affected: "2.29.9" }))] },
  { id: "GHSA-twice", aliases: ["CVE-2019-1"], summary: "two affected entries",
    database_specific: { severity: "CRITICAL" },
    affected: [npm("jquery", range({ introduced: "0" }, { fixed: "1.9.0" })),
               npm("jquery", range({ introduced: "1.6.0" }, { fixed: "2.0.0" }))] },
  { id: "MAL-2024-1", summary: "Malicious code in esri (npm)",
    affected: [npm("esri", range({ introduced: "0" }))] },
  { id: "GHSA-gone", summary: "withdrawn", withdrawn: "2024-01-01T00:00:00Z",
    affected: [npm("axios", range({ introduced: "0" }))] },
  // two vulnerable spans in one range; the gap between them is safe
  { id: "GHSA-gap", summary: "two spans", database_specific: { severity: "HIGH" },
    affected: [npm("bootstrap", range({ introduced: "2.0.0" }, { fixed: "3.4.1" }, { introduced: "4.0.0" }, { fixed: "4.3.1" }))] },
];
const QUERIES = [
  ["lodash", "4.17.20"], ["lodash", "4.17.21"], ["lodash", "3.0.0"],
  ["jQuery", "1.1"], ["jQuery", "1.2"], ["jQuery", "1.7.0"], ["jQuery", "3.4.1"],
  ["jQuery", "3.5.0"], ["jQuery", "3.5.0-rc1"],
  ["moment", "2.29.1"], ["Moment.js", "2.29.1"], ["moment", "2.29.2"], ["moment", "1.9.0"],
  ["DOMPurify", "2.0.0"], ["DOMPurify", "2.0.2"], ["unknown", "1.0.0"],
  ["moment", "2.29.10"], ["moment", "2.29.9"], ["jQuery", "3.5"],
  ["esri", "4.0"], ["axios", "0.21.0"], ["Bootstrap", "3.3.7"], ["Bootstrap", "3.4.1"], ["Bootstrap", "4.1.0"],
];

const compacted = RECORDS.map((r) => OsvDB.compact(r));
const js = new OsvDB(compacted.filter(Boolean));
const jsOut = { compact: compacted, found: QUERIES.map(([c, v]) => js.vulnsFor(c, v)) };

const PY = process.env.JSINV_PY || (process.platform === "win32" ? "python" : "python3");
const run = spawnSync(PY, ["-c", `
import json, sys
sys.path.insert(0, sys.argv[1])
import jsinv_core as core
data = json.load(sys.stdin)
db = core.OsvDB()
for r in data["records"]:
    db.add_record(r)
print(json.dumps({"compact": [core.OsvDB.compact(r) for r in data["records"]],
                  "found": [db.vulns_for(c, v) for c, v in data["queries"]]}))
`, REPO], { input: JSON.stringify({ records: RECORDS, queries: QUERIES }), encoding: "utf8" });
if (run.status !== 0) {
  console.log(`python failed (${PY}): ${run.error || run.stderr}`);
  process.exit(1);
}
const pyOut = JSON.parse(run.stdout);

// Key order differs between the two serialisers; compare canonical JSON.
const canon = (x) => JSON.stringify(x, (k, v) =>
  v && typeof v === "object" && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map((key) => [key, v[key]])) : v);

let passed = 0, failed = 0;
const check = (name, a, b) => {
  if (canon(a) === canon(b)) passed++;
  else { failed++; console.log(`FAIL ${name}\n  js: ${canon(a)}\n  py: ${canon(b)}`); }
};
const JAR = process.env.JSINV_JAR || path.join(REPO, "burp", "build", "libs", "jsinv-montoya.jar");
let javaOut = null;
if (fs.existsSync(JAR)) {
  const r = spawnSync("java", ["-cp", JAR, "jsinv.engine.ParityCli"],
    { input: JSON.stringify({ op: "osv", records: RECORDS, queries: QUERIES }), encoding: "utf8" });
  if (r.status !== 0) {
    console.log(`java failed: ${r.error || r.stderr}`);
    process.exit(1);
  }
  javaOut = JSON.parse(r.stdout);
} else {
  console.log(`skip  java engine: ${path.relative(REPO, JAR)} not built`);
}
RECORDS.forEach((r, i) => check(`compact ${r.id}`, jsOut.compact[i], pyOut.compact[i]));
QUERIES.forEach(([c, v], i) => check(`${c} ${v}`, jsOut.found[i], pyOut.found[i]));
if (javaOut) {
  RECORDS.forEach((r, i) => check(`java compact ${r.id}`, javaOut.compact[i], pyOut.compact[i]));
  QUERIES.forEach(([c, v], i) => check(`java ${c} ${v}`, javaOut.found[i], pyOut.found[i]));
}
// Guard against both sides agreeing on nothing: the fixture must actually match.
check("lodash 4.17.20 is found", jsOut.found[0].map((x) => x.id), ["GHSA-lodash"]);
check("non-npm record ignored", compacted[3], null);
check("one finding per record", jsOut.found[5].map((x) => x.id).sort(), ["GHSA-jquery", "GHSA-twice"]);
check("last_affected 2.29.9 does not cover 2.29.10", pyOut.found[16].map((x) => x.id), []);
check("last_affected 2.29.9 covers 2.29.9", pyOut.found[17].map((x) => x.id), ["GHSA-last"]);
check("malware records and withdrawn advisories flag nothing", [pyOut.found[19], pyOut.found[20]], [[], []]);
check("each span has its own fix; the gap is safe", pyOut.found.slice(21).map((f) => f.map((x) => x.below)), [["3.4.1"], [], ["4.3.1"]]);
check("jQuery 3.5 counts as fixed by 3.5.0", pyOut.found[18].map((x) => x.id), []);

console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
