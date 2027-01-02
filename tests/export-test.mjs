// tests/export-test.mjs - the browser extension's CSV and Markdown reports, and common.js.
//
// The same hostile-input checks as tests/output_test.py, against jsinv-ext/export.js:
// formulas neutralised, quotes and line breaks kept inside one CSV cell, a BOM
// so Excel reads UTF-8, Markdown that cannot render links or HTML.
//
//   node tests/export-test.mjs

import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ex = await import(pathToFileURL(path.join(REPO, "jsinv-ext", "export.js")).href);
const { ago, parsePairing } = await import(pathToFileURL(path.join(REPO, "jsinv-ext", "common.js")).href);

let passed = 0, failed = 0;
const check = (name, got, want) => {
  if (JSON.stringify(got) === JSON.stringify(want)) passed++;
  else { failed++; console.log(`FAIL ${name}\n  got:  ${JSON.stringify(got)}\n  want: ${JSON.stringify(want)}`); }
};

/** Minimal RFC 4180 reader, so the test does not trust the writer's idea of quoting. */
function parseCsv(text) {
  const rows = []; let row = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') q = false;
      else cell += c;
    } else if (c === '"') q = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\r" && text[i + 1] === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; i++; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

for (const [v, want] of [["=HYPERLINK(1)", "'=HYPERLINK(1)"], ["+1", "'+1"], ["-x", "'-x"],
  ["@A", "'@A"], ["-", "-"], ["jquery", "jquery"], ["a,b", '"a,b"'], ['a"b', '"a""b"'],
  ["a\rb", '"a\rb"'], [" pad", '" pad"'], [null, ""]]) {
  check(`csvCell ${JSON.stringify(v)}`, ex.csvCell(v), want);
}

const rows = [{
  component: 'Ünïcode, "CMS"', version: "=1+1", confidence: "high",
  methods: ["meta-generator"], origins: ["passive"],
  vulns: [{ severity: "info", cve: "", id: "X-1", summary: "<b>info</b>", below: "", source: "osv" }],
  locations: [{ file: "https://t.example/a,b.html", line: 3, col: 1,
    evidence: 'He said "hi"\r\nnext', method: "meta-generator" }],
}];
const csv = ex.toCsv(rows);
check("csv BOM", csv.charCodeAt(0), 0xfeff);
check("csv CRLF", csv.endsWith("\r\n"), true);
const parsed = parseCsv(csv.slice(1));
check("csv rows", parsed.length, 2);
check("csv component", parsed[1][0], 'Ünïcode, "CMS"');
check("csv version neutralised", parsed[1][1], "'=1+1");
check("csv header matches the CLI", parsed[0].join(","), "component,version,confidence,detected_via,discovered_by,hits,file,line,col,evidence,cves,severity,max_severity,fixed_in,vuln_sources");
check("csv severity", parsed[1][12], "Info");
check("csv evidence one line", parsed[1][9], 'He said "hi" next');

check("mdText", ex.mdText("a*b_[c](http://x)#<img>|`"), "a\\*b\\_\\[c\\](http://x)\\#&lt;img&gt;/'");
check("mdCode backtick", ex.mdCode("a`b|c"), "a'b/c");
const md = ex.toMarkdown({ rows, assets: [], origin: "https://t.example",
  dbInfo: { labels: ["retire"], counts: { retire: 78 }, updated: { retire: { updated: Date.UTC(2026, 11, 6) } } } },
new Date(Date.UTC(2026, 11, 6, 8, 0)));
check("md provenance", md.includes("| Vulnerability data | retire.js (78 records, updated 2026-12-06) |"), true);
check("md no raw html", md.includes("<"), false);
check("md advisory id when no CVE", md.includes("| X-1 |"), true);
check("md no database", ex.toMarkdown({ rows: [], assets: [] }).includes("none loaded"), true);
check("stamp", ex.exportStamp("https://t.example:8443", new Date(Date.UTC(2026, 11, 6, 8, 5))),
  "jsinv-t.example_8443-202612060805");

// The pairing code decides where the Burp token is sent: loopback over http, nothing else.
const tok = "a1".repeat(18);
check("pairing code", JSON.stringify(parsePairing(` http://127.0.0.1:27850#${tok}\n`)),
  JSON.stringify({ url: "http://127.0.0.1:27850", token: tok }));
check("pairing code, localhost with a slash", parsePairing(`http://localhost:27850/#${tok}`)?.url, "http://localhost:27850");
for (const bad of ["", null, `https://127.0.0.1:27850#${tok}`, `http://evil.test:27850#${tok}`,
  `http://127.0.0.1.evil.test:27850#${tok}`, `http://127.0.0.1:27850/x#${tok}`, `http://127.0.0.1#${tok}`,
  "http://127.0.0.1:27850#a1b2", "http://127.0.0.1:27850#" + "zz".repeat(18)]) {
  check(`not a pairing code: ${bad}`, parsePairing(bad), null);
}
for (const [secs, want] of [[-5, "just now"], [44, "just now"], [60, "1 min ago"], [3599, "60 min ago"],
  [7200, "2 h ago"], [86400, "1 day ago"], [259200, "3 days ago"]]) {
  check(`ago ${secs}s`, ago(Date.now() - secs * 1000), want);
}

console.log(`${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
