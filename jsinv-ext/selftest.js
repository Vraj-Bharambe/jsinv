// selftest.js - proves the JavaScript engine detects exactly what the Python core does.
//
// Runs the SAME fixtures as `python3 jsinv.py --selftest`, loaded from rules.js
// (generated from jsinv_core.py). Every case is a bug that was found and fixed, so
// a failure here is a real regression.
//
// Run from a terminal:   node jsinv-ext/selftest.js
// Run inside the popup:  the "Self-test" button calls runSelftest()

import { SELFTEST, REDIRECT_SELFTEST, SEVERITY_SELFTEST, CORE_VERSION, SIGNATURES, MARKERS }
  from "./rules.js";
import { detect, detectPath, detectHtmlExtras, extractRedirects, severityLabel } from "./detect.js";
import { OsvDB, SnykDB, VulnStore } from "./vulndb.js";

export function runSelftest() {
  let passed = 0, failed = 0;
  const lines = [];

  const pad = (s, n) => String(s).padEnd(n);

  // ---- detection fixtures ----------------------------------------------
  for (const t of SELFTEST) {
    const found = t.mode === "text" ? detect(t.input, "selftest", { presence: false })
      : t.mode === "html" ? detectHtmlExtras(t.input, "selftest")
      : detectPath(t.input);
    const got = new Set(found.map((f) => `${f.component}\u0000${f.version}`));
    const problems = [];
    for (const [comp, ver] of t.expect) {
      if (!got.has(`${comp}\u0000${ver}`)) {
        problems.push(`missing ${comp} ${ver || "(no version)"}`);
      }
    }
    for (const [comp, ver] of t.forbid) {
      if (got.has(`${comp}\u0000${ver}`)) problems.push(`false positive ${comp} ${ver}`);
    }
    if (problems.length) {
      failed++;
      lines.push(`FAIL  ${pad(t.label, 26)} ${problems.join("; ")}`);
      lines.push(`      got: ${[...got].map((g) => g.replace("\u0000", " ")).join(", ") || "nothing"}`);
    } else {
      passed++;
      const shown = t.expect.map(([c, v]) => `${c} ${v}`).join(", ") || "(no match expected)";
      lines.push(`ok    ${pad(t.label, 26)} ${shown}`);
    }
  }

  // ---- redirect extraction ---------------------------------------------
  for (const t of REDIRECT_SELFTEST) {
    const got = extractRedirects(t.input);
    const missing = t.expect.filter((e) => !got.has(e));
    if (missing.length || (t.expect.length === 0 && got.size > 0)) {
      failed++;
      lines.push(`FAIL  ${pad(t.label, 26)} missing=${missing} got=${[...got]}`);
    } else {
      passed++;
      lines.push(`ok    ${pad(t.label, 26)} ${[...got].join(", ") || "(none expected)"}`);
    }
  }

  // ---- severity normalisation -------------------------------------------
  for (const t of SEVERITY_SELFTEST) {
    const got = severityLabel(t.input);
    if (got !== t.expect) {
      failed++;
      lines.push(`FAIL  ${pad(t.label, 26)} expected ${t.expect} got ${got}`);
    } else {
      passed++;
      lines.push(`ok    ${pad(t.label, 26)} ${got}`);
    }
  }

  // ---- vulnerability databases -------------------------------------------
  const osv = new OsvDB();
  osv.addRecord({
    id: "GHSA-p6mc-m468-83gg", aliases: ["CVE-2020-8203"],
    summary: "Prototype pollution in lodash",
    database_specific: { severity: "HIGH" },
    affected: [{
      package: { name: "lodash", ecosystem: "npm" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.19" }] }],
    }],
  });
  for (const [label, version, shouldHit] of [
    ["osv fixed range vulnerable", "4.17.15", true],
    ["osv fixed range patched", "4.17.19", false],
    ["osv fixed range above", "4.17.21", false],
  ]) {
    const hits = osv.vulnsFor("Lodash", version);
    if (!!hits.length !== shouldHit) {
      failed++;
      lines.push(`FAIL  ${pad(label, 26)} expected hit=${shouldHit} got ${hits.length}`);
    } else if (hits.length && (hits[0].severity !== "high" || !hits[0].cve.includes("CVE-2020-8203"))) {
      failed++;
      lines.push(`FAIL  ${pad(label, 26)} wrong record ${JSON.stringify(hits[0])}`);
    } else {
      passed++;
      lines.push(`ok    ${pad(label, 26)} ${hits.length ? hits[0].cve + " " + hits[0].severity_label : "not vulnerable"}`);
    }
  }

  // An OSV record with no database_specific.severity, only a CVSS vector. This
  // is the shape that used to report "-" for a 9.8 Critical.
  const vecDb = new OsvDB();
  vecDb.addRecord({
    id: "GHSA-vector-only", aliases: ["CVE-2024-0001"],
    summary: "Vector-only advisory",
    severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    affected: [{
      package: { name: "lodash", ecosystem: "npm" },
      ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "5.0.0" }] }],
    }],
  });
  const vecHits = vecDb.vulnsFor("Lodash", "4.17.15");
  if (vecHits.length === 1 && vecHits[0].severity === "critical") {
    passed++;
    lines.push(`ok    ${pad("osv vector-only severity", 26)} ${vecHits[0].severity_label} from vector`);
  } else {
    failed++;
    lines.push(`FAIL  ${pad("osv vector-only severity", 26)} got ${JSON.stringify(vecHits)}`);
  }

  const snyk = new SnykDB();
  snyk.ingest({
    vulnerabilities: [{
      packageName: "jquery", severity: "medium", id: "SNYK-JS-JQUERY-174006",
      title: "Cross-site Scripting (XSS)", fixedIn: ["3.5.0"],
      identifiers: { CVE: ["CVE-2020-11022"] },
      semver: { vulnerable: [">=1.2.0 <3.5.0"] }, cvssScore: 6.1,
    }],
  });
  for (const [label, version, shouldHit] of [
    ["snyk semver vulnerable", "1.12.4", true],
    ["snyk semver patched", "3.5.1", false],
  ]) {
    const hits = snyk.vulnsFor("jQuery", version);
    if (!!hits.length !== shouldHit) {
      failed++;
      lines.push(`FAIL  ${pad(label, 26)} expected hit=${shouldHit} got ${hits.length}`);
    } else {
      passed++;
      lines.push(`ok    ${pad(label, 26)} ${hits.length ? hits[0].severity_label + " " + hits[0].cve : "not vulnerable"}`);
    }
  }

  const store = new VulnStore().add("osv", osv).add("snyk", snyk);
  const merged = store.vulnsFor("Lodash", "4.17.15");
  if (merged.length === 1 && merged[0].severity === "high") {
    passed++;
    lines.push(`ok    ${pad("multi-source merge", 26)} merged from ${merged[0].source}`);
  } else {
    failed++;
    lines.push(`FAIL  ${pad("multi-source merge", 26)} got ${JSON.stringify(merged)}`);
  }

  lines.push("");
  lines.push(`${passed} passed, ${failed} failed, ${SIGNATURES.length} signatures, ` +
             `${MARKERS.length} markers (core ${CORE_VERSION})`);
  return { passed, failed, lines };
}

// Node entry point. In the browser this module is imported, not executed.
//
// The usual `import.meta.url === \`file://${process.argv[1]}\`` idiom is POSIX-only:
// on Windows import.meta.url is file:///C:/... while argv[1] is C:\\..., so the
// comparison never matches, this block never runs, and the self-test exits 0
// having tested nothing. pathToFileURL normalises both sides on every platform.
const isNode = typeof process !== "undefined" && process.versions && process.versions.node;
let isMain = false;
if (isNode) {
  try {
    const { pathToFileURL } = await import("node:url");
    isMain = import.meta.url === pathToFileURL(process.argv[1]).href;
  } catch {
    isMain = false;
  }
}
if (isMain) {
  const { passed, failed, lines } = runSelftest();
  console.log("\n" + "=".repeat(78));
  console.log(` DETECTION SELF-TEST - JavaScript engine (core ${CORE_VERSION})`);
  console.log(" Must match `python3 jsinv.py --selftest` exactly.");
  console.log("=".repeat(78));
  console.log(lines.join("\n"));
  process.exit(failed ? 1 : 0);
}
