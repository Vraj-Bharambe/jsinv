// export.js - the CSV, Markdown and SBOM reports, built from the panel's state.
//
// No DOM and no browser API here, so tests/export-test.mjs runs the same code
// in Node. Everything a report shows about a component (its name, version and
// evidence) comes from the target - a generator meta tag, a banner - so every
// cell is treated as hostile: formulas are neutralised in CSV, markup is escaped
// in Markdown.

import { severityLabel, severityRank, maxSeverity, npmName } from "./detect.js";
import { CORE_VERSION, NPM_NAMES } from "./rules.js";

export const sevOf = (row) => (row.vulns && row.vulns.length ? maxSeverity(row.vulns) : "");

// ---------------------------------------------------------------- CSV
const FORMULA = /^[=+\-@\t\r]/;

/** One RFC 4180 cell. A leading =, +, -, @ is prefixed with ' so a spreadsheet
 *  shows it as text instead of running it (=HYPERLINK(...), =cmd|...). */
export function csvCell(value) {
  let s = value == null ? "" : String(value);
  if (s && s !== "-" && FORMULA.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) || s !== s.trim() ? `"${s.replace(/"/g, '""')}"` : s;
}

const oneLine = (s, limit) => {
  const t = String(s == null ? "" : s).replace(/[\r\n]+/g, " ").trim();
  return t.length > limit ? `${t.slice(0, Math.max(4, limit - 3))}...` : t;
};

/** The whole file: a BOM (so Excel reads UTF-8, not the local code page), CRLF. */
export function toCsv(rows) {
  // Same columns, in the same order, as the CLI and Burp (jsinv_core.csv_rows).
  const head = ["component", "version", "confidence", "detected_via", "discovered_by",
    "hits", "file", "line", "col", "evidence", "cves", "severity", "max_severity", "fixed_in", "vuln_sources"];
  const lines = [head.map(csvCell).join(",")];
  for (const r of rows) {
    const vulns = r.vulns || [];
    const cves = vulns.map((v) => v.cve).filter(Boolean).join("; ");
    const fixed = [...new Set(vulns.map((v) => v.below).filter(Boolean))].join("; ");
    const srcs = [...new Set(vulns.map((v) => v.source).filter(Boolean))].join("; ");
    const sevs = [...new Set(vulns.map((v) => v.severity).filter(Boolean))]
      .sort((a, b) => severityRank(a) - severityRank(b)).map(severityLabel).join("; ");
    const top = vulns.length ? severityLabel(maxSeverity(vulns)) : "";
    const locs = r.locations && r.locations.length ? r.locations : [{}];
    for (const loc of locs) {
      lines.push([r.component, r.version, r.confidence, loc.method || (r.methods || []).join("|"),
        [...(r.origins && r.origins.length ? r.origins : ["static"])].sort().join(", "),
        (r.locations || []).length, loc.file || "", loc.line ?? "", loc.col ?? "",
        oneLine(loc.evidence, 300), cves, sevs, top, fixed, srcs]
        .map(csvCell).join(","));
    }
  }
  return `﻿${lines.join("\r\n")}\r\n`;
}

// ---------------------------------------------------------------- Markdown
/** Text for a table cell or heading: one line, no table-breaking |, and the
 *  characters that would turn a name into emphasis, a link or HTML escaped. */
export function mdText(value, limit = 160) {
  return oneLine(value, limit)
    .replace(/\|/g, "/").replace(/`/g, "'").replace(/\s{2,}/g, " ")
    .replace(/\\/g, "\\\\").replace(/([*_[\]#])/g, "\\$1")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

/** Text inside a `code span`: nothing renders there, but a backtick would end it. */
export const mdCode = (value, limit = 200) =>
  oneLine(value, limit).replace(/\|/g, "/").replace(/`/g, "'");

const DB_NAMES = { retire: "retire.js", osv: "OSV", snyk: "Snyk" };

/** "retire.js (78 records, updated 2026-12-06); OSV (...)" - what "0 vulnerable" was checked against. */
export function describeDatabases(dbInfo) {
  const info = dbInfo || {};
  const parts = (info.labels || []).map((k) => {
    const upd = info.updated && info.updated[k] && info.updated[k].updated;
    return `${DB_NAMES[k] || k} (${(info.counts || {})[k] || 0} records` +
      `${upd ? `, updated ${new Date(upd).toISOString().slice(0, 10)}` : ""})`;
  });
  return parts.join("; ") || "none loaded - severities are not shown";
}

export function shortLocation(loc) {
  if (!loc) return "-";
  const f = String(loc.file || "");
  const pos = (loc.line > 1 || loc.col > 1) ? `:${loc.line}:${loc.col}` : "";
  if (f.includes(" -> ")) {
    const src = f.split(" -> ")[1].split("://").pop().replace(/^[/.]+/, "");
    const parts = src.split("/").filter((p) => p && p !== ".");
    return "map:" + parts.slice(-3).join("/") + pos;
  }
  if (f.includes("[browser runtime]")) return "browser runtime";
  return (f.split("?")[0].replace(/\/$/, "").split("/").pop() || f || "-") + pos;
}

export function toMarkdown(state, now = new Date()) {
  const rows = state.rows || [];
  const vuln = rows.filter((r) => r.vulns && r.vulns.length)
    .sort((a, b) => severityRank(sevOf(a)) - severityRank(sevOf(b)));
  const out = ["# Client-side component inventory", "", "| | |", "|---|---|",
    `| Target | ${mdText(state.origin)} |`,
    `| Generated | ${now.toISOString().slice(0, 19).replace("T", " ")} |`,
    `| Files analysed | ${(state.assets || []).length} |`,
    `| Vulnerability data | ${mdText(describeDatabases(state.dbInfo), 300)} |`,
    `| Components identified | ${rows.length} |`,
    `| Known-vulnerable | ${vuln.length} |`, "",
    "## 1. Component inventory", "",
    "| # | Component | Version | Severity | Confidence | Detected via | Location |",
    "|---:|---|---|---|---|---|---|"];
  const sorted = rows.slice().sort((a, b) =>
    severityRank(sevOf(a)) - severityRank(sevOf(b)) ||
    String(a.component).localeCompare(String(b.component)));
  sorted.forEach((r, i) => {
    const loc = r.locations && r.locations[0];
    out.push(`| ${i + 1} | ${mdText(r.component, 60)}${r.vulns && r.vulns.length ? " **!**" : ""} | ` +
      `\`${mdCode(r.version || "-", 40)}\` | ${r.vulns && r.vulns.length ? severityLabel(sevOf(r)) : "-"} | ` +
      `${mdText(r.confidence, 12)} | ${mdText((r.methods || []).join(", "), 60)} | ` +
      `\`${mdCode(shortLocation(loc), 90)}\` |`);
  });
  out.push("", "*Rows marked **!** have known vulnerabilities. An empty version means the " +
    "component was identified but ships no version string — normal for production builds.*", "");

  if (vuln.length) {
    out.push("## 2. Components with known vulnerabilities", "",
      "| Component | Version | Severity | CVE | Summary | Fixed in | Source | File |",
      "|---|---|---|---|---|---|---|---|");
    for (const r of vuln) {
      const file = r.locations && r.locations[0] ? r.locations[0].file : "-";
      for (const v of r.vulns) {
        out.push(`| ${mdText(r.component, 60)} | \`${mdCode(r.version, 40)}\` | ` +
          `${severityLabel(v.severity)} | ${mdText(v.cve || v.id || "-", 60)} | ` +
          `${mdText(v.summary || "-", 150)} | ${mdText(v.below || "-", 30)} | ` +
          `${mdText(v.source || "-", 20)} | \`${mdCode(file)}\` |`);
      }
    }
    out.push("");
  }

  out.push(`## ${vuln.length ? 3 : 2}. Evidence`, "");
  for (const r of sorted) {
    out.push(`### ${mdText(r.component, 80)} ${r.version ? mdText(r.version, 40) : "(version unknown)"}`, "");
    for (const loc of (r.locations || []).slice(0, 5)) {
      out.push(`- \`${mdCode(`${loc.file}${loc.line > 1 ? `:${loc.line}:${loc.col}` : ""}`)}\` ` +
        `(${mdText(loc.method, 40)})`);
    }
    out.push("");
  }
  return out.join("\n");
}

// ---------------------------------------------------------------- CycloneDX
// Ports of npm_purl and cyclonedx in jsinv_core.py; tests/engine-parity.mjs compares them.
const NPM_METHODS = ["package.json", "cdn-pkg@ver", "map:source-path", "map:node_modules", "url:node_modules"];

/** Package URL, or "" when the npm name would be a guess. */
export function npmPurl(row) {
  const comp = row.component.trim();
  const version = row.version || "";
  if (!(Object.hasOwn(NPM_NAMES, comp.toLowerCase()) || comp.startsWith("@")
    || (row.methods || []).some((m) => NPM_METHODS.includes(m)))) return "";
  const name = npmName(comp).toLowerCase();
  if (!/^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/.test(name)
    || !/^[0-9A-Za-z.+~_-]*$/.test(version)) return "";
  return `pkg:npm/${name.replace("@", "%40")}${version ? `@${version.replaceAll("+", "%2B")}` : ""}`;
}

/** The inventory as a CycloneDX 1.6 SBOM, with its known vulnerabilities. */
export function toCycloneDx(rows, target) {
  const components = [], vulnerabilities = [];
  for (const r of rows) {
    const ref = `${r.component}@${r.version || ""}`;
    const purl = npmPurl(r);
    components.push({
      type: r.component.startsWith("asset:") ? "file" : "library", "bom-ref": ref, name: r.component,
      ...(r.version && { version: r.version }), ...(purl && { purl }),
      properties: [{ name: "jsinv:confidence", value: r.confidence }],
      evidence: { occurrences: (r.locations || []).map((l) => ({
        location: l.file, ...(l.line && { line: l.line }), additionalContext: l.method })) },
    });
    for (const v of r.vulns || []) {
      // one advisory can name several CVEs; an importer needs one id per entry
      const cves = (v.cve || "").split(",").map((x) => x.trim()).filter(Boolean);
      for (const id of cves.length ? cves : [v.id]) {
        vulnerabilities.push({
          ...(id && { id }), ...(v.source && { source: { name: v.source } }),
          ratings: [{ severity: v.severity || "unknown" }],
          ...(v.summary && { description: v.summary }),
          ...(v.below && { recommendation: `Upgrade to ${v.below} or later` }),
          ...(/^https?:\/\//.test(v.info || "") && { advisories: [{ url: v.info }] }),
          affects: [{ ref }],
        });
      }
    }
  }
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX", specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`, version: 1,
    metadata: {
      timestamp: `${new Date().toISOString().slice(0, 19)}Z`,
      tools: { components: [{ type: "application", name: "jsinv", version: CORE_VERSION }] },
      component: { type: "application", "bom-ref": "target", name: target },
    },
    components,
    dependencies: [{ ref: "target", dependsOn: components.map((c) => c["bom-ref"]) }],
    vulnerabilities,
  };
}

/** jsinv-<host>-<yyyymmddhhmm> */
export function exportStamp(origin, now = new Date()) {
  const host = (origin || "page").replace(/^https?:\/\//, "").replace(/[^\w.-]/g, "_");
  const d = now.toISOString().slice(0, 16).replace(/[-:T]/g, "");
  return `jsinv-${host}-${d}`;
}
