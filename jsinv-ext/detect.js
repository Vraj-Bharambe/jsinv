// detect.js - static detection engine, JavaScript side.
//
// A faithful translation of jsinv_core.py's detect()/detect_path()/detect_sourcemap(),
// driven entirely by the tables in rules.js (which are GENERATED from the Python
// core). No pattern is written here, so this file cannot drift from the core: only
// the control flow lives here, and selftest.js proves it behaves identically.
//
// Design rules carried over from the core, do not regress them:
//   R1 Recall beats precision. A false positive is eyeballed in seconds; a false
//      negative silently ships an unreported vulnerable library.
//   R2 Not every component ships a version. Production builds tree-shake version
//      strings, so report the component with an empty version rather than nothing.
//   R3 Static scanning cannot see runtime state - that is what collector.js is for.

import {
  SIGNATURES, MARKERS, PRESENCE, RE, GENERIC_NAME_BLOCKLIST, CANONICAL,
  REGISTRY_NAMES, NPM_NAMES, SEVERITY_RANK, SEVERITY_LABEL, SEVERITY_ALIASES,
} from "./rules.js";

export const DEFAULT_SCAN_LIMIT = 4_000_000;
// Ceiling on distinct versions reported per signature. Two or three copies of one
// library in a bundle is normal; a dozen means a runaway pattern, not a finding.
export const MAX_SIG_VERSIONS = 12;

// ---------------------------------------------------------------- compiled tables
// Compiled once at module load. Signatures carry /g because every distinct
// version in a file must be reported, not just the first; allMatches() resets
// lastIndex on entry and exit so no state leaks between calls.
const SIG_COMPILED = SIGNATURES.map(([n, p]) => [n, new RegExp(p, "gi")]);
const MARKER_COMPILED = MARKERS.map(([n, p]) => [n, new RegExp(p)]);
const PRESENCE_COMPILED = PRESENCE.map(([n, p]) => [n, new RegExp(p)]);

function rx(name, extraFlags = "") {
  const spec = RE[name];
  const flags = [...new Set((spec.flags + extraFlags).split(""))].join("");
  return new RegExp(spec.src, flags);
}

// Global variants for the detectors that need every match, not just the first.
const G = {
  PKG_JSON: rx("RE_PKG_JSON", "g"),
  PKG_JSON_REV: rx("RE_PKG_JSON_REV", "g"),
  PKG_PAIR: rx("RE_PKG_PAIR", "g"),
  PKG_SHARE: rx("RE_PKG_SHARE", "g"),
  BANNER: rx("RE_BANNER", "g"),
  BANNER_BARE: rx("RE_BANNER_BARE", "g"),
  REGISTRY: rx("RE_REGISTRY", "g"),
  GLOBAL_VERSION: rx("RE_GLOBAL_VERSION", "g"),
  NPM_AT: rx("RE_NPM_AT", "g"),
  NODE_MODULES: rx("RE_NODE_MODULES", "g"),
  META_GEN: rx("RE_META_GEN", "g"),
  NG_VERSION: rx("RE_NG_VERSION", "g"),
  META_REFRESH: rx("RE_META_REFRESH", "g"),
  META_REFRESH_REV: rx("RE_META_REFRESH_REV", "g"),
  JS_REDIRECT: rx("RE_JS_REDIRECT", "g"),
  JS_REDIRECT_CALL: rx("RE_JS_REDIRECT_CALL", "g"),
};
const S = {
  CDNJS: rx("RE_CDNJS"),
  DIR_VER: rx("RE_DIR_VER"),
  BANNER_FILE: rx("RE_BANNER_FILE"),
  FILENAME_VER: rx("RE_FILENAME_VER"),
  QS_VER: rx("RE_QS_VER"),
  NPM_AT: rx("RE_NPM_AT"),
  SOURCEMAP: rx("RE_SOURCEMAP"),
  VER_SUFFIX_JUNK: rx("VER_SUFFIX_JUNK"),
};

/** Version held in a minified variable: the nearest earlier `ref = "x.y"`.
 *  shortcut: nearest assignment, not scope-aware (same as jsinv_core.resolve_ref). */
function resolveRef(text, ref, before, number = "[0-9]+\\.[0-9]+[\\w.\\-]*") {
  if (!ref) return "";
  const esc = ref.replace(/\$/g, "\\$");
  const re = new RegExp(`(?:^|[^\\w$.])${esc}\\s*=\\s*["'\`](${number})["'\`]`, "g");
  let last = "";
  for (const m of allMatches(re, text.slice(0, before))) last = m[1];
  return last;
}

/** Iterate all matches of a /g regex without leaking lastIndex. */
function* allMatches(re, text) {
  re.lastIndex = 0;
  try {
    let m;
    while ((m = re.exec(text)) !== null) {
      yield m;
      if (m.index === re.lastIndex) re.lastIndex++; // guard zero-width matches
    }
  } finally {
    // try/finally, not a trailing statement: a caller that breaks out of the
    // loop would otherwise leave lastIndex set and make the NEXT scan of this
    // regex start mid-file. These regexes are module-level and reused forever.
    re.lastIndex = 0;
  }
}

// ---------------------------------------------------------------- helpers
export function canon(name) {
  const n = (name || "").trim();
  const keys = [
    n.toLowerCase(),
    n.toLowerCase().replace(".js", "").trim(),
    n.toLowerCase().replace(".js", "").replace(/-/g, " ").trim(),
  ];
  for (const k of keys) if (CANONICAL[k]) return CANONICAL[k];
  return n;
}

export function registryName(raw) {
  if (REGISTRY_NAMES[raw]) return REGISTRY_NAMES[raw];
  return raw.replace(/(?!^)(?=[A-Z])/g, "-").toLowerCase();
}

export function cleanVersion(v) {
  let out = (v || "").trim().replace(/^[.\-_ ]+|[.\-_ ]+$/g, "");
  let prev = null;
  while (prev !== out) {
    prev = out;
    out = out.replace(S.VER_SUFFIX_JUNK, "").replace(/^[.\-_]+|[.\-_]+$/g, "");
  }
  return out;
}

/** Version comparison matching the core's ver_key(): text parts before numbers and before a missing part. */
export function verKey(v) {
  v = String(v || "").split("+")[0];   // "+..." is build metadata, not order: 1.8.3+sha.5 == 1.8.3
  const dash = v.indexOf("-"), base = v.slice(0, Math.max(dash, 0));
  // a number right after the first dash is a pre-release too: 1.8.3-1 < 1.8.3
  const preAt = /^[\d.]*\d[\d.]*$/.test(base) ? base.split(".").filter(Boolean).length : -1;
  return v.split(/[.\-_]/).filter(Boolean).map((p, i) =>
    /^\d+$/.test(p) ? [i === preAt ? -2 : 0, BigInt(p), ""] : [-1, 0n, p.toLowerCase()]);   // BigInt: as exact as Python's int; text below 0: 3.0.0-rc1 < 3.0.0
}

/** -1, 0 or 1; a missing part counts as zero (2.0 == 2.0.0), as core.ver_cmp. */
export function verCmp(a, b) {
  const ka = verKey(a), kb = verKey(b);
  for (let i = 0; i < Math.max(ka.length, kb.length); i++) {
    const x = ka[i] || [0, 0n, ""], y = kb[i] || [0, 0n, ""];
    for (let j = 0; j < 3; j++) {
      if (x[j] < y[j]) return -1;
      if (x[j] > y[j]) return 1;
    }
  }
  return 0;
}
export const verLt = (a, b) => verCmp(a, b) < 0;
export const verGe = (a, b) => verCmp(a, b) >= 0;

export function lineCol(text, pos) {
  const line = (text.slice(0, pos).match(/\n/g) || []).length + 1;
  return [line, pos - text.lastIndexOf("\n", pos - 1)];
}

export function snippet(text, pos, width = 110) {
  return text.slice(Math.max(0, pos - 30), pos + width)
    .replace(/[\r\n]/g, " ").replace(/\s{2,}/g, " ").trim().slice(0, 180);
}

export function npmName(component) {
  const c = (component || "").trim();
  const low = c.toLowerCase();
  if (NPM_NAMES[low]) return NPM_NAMES[low];
  if (c.startsWith("@")) return c;
  if (/^[a-z0-9][\w.\-]*$/.test(c)) return c;
  return low.replace(/ /g, "-").replace(".js", "");
}

// ---------------------------------------------------------------- severity
export function severityFromCvss(score) {
  const s = parseFloat(score);
  if (Number.isNaN(s)) return "";
  if (s >= 9.0) return "critical";
  if (s >= 7.0) return "high";
  if (s >= 4.0) return "medium";
  if (s > 0) return "low";
  return "info";
}

// CVSS v3.0/v3.1 base-score metric weights, from the specification.
// Mirrors jsinv_core.cvss_base_score(); SEVERITY_SELFTEST holds vector cases that
// both engines must score identically, so this cannot drift unnoticed.
const CVSS_W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0.0 },
  I: { H: 0.56, L: 0.22, N: 0.0 },
  A: { H: 0.56, L: 0.22, N: 0.0 },
};
// Privileges Required is weighted differently when Scope is Changed.
const CVSS_PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.50 } };

/** The spec's Roundup: one decimal, always upward, without float drift. */
function cvssRoundup(value) {
  const i = Math.round(value * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

/** CVSS v3.x base score from a vector string, or null if unparseable. */
export function cvssBaseScore(vector) {
  if (!vector) return null;
  const parts = {};
  for (const item of String(vector).split("/")) {
    const at = item.indexOf(":");
    if (at > 0) parts[item.slice(0, at).trim().toUpperCase()] = item.slice(at + 1).trim().toUpperCase();
  }
  if (!parts.AV) return null;
  const scope = parts.S || "U";
  const av = CVSS_W.AV[parts.AV], ac = CVSS_W.AC[parts.AC];
  const pr = (CVSS_PR[scope] || {})[parts.PR], ui = CVSS_W.UI[parts.UI];
  const c = CVSS_W.C[parts.C], i = CVSS_W.I[parts.I], a = CVSS_W.A[parts.A];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined)) return null;
  const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
  const impact = scope === "C"
    ? 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return cvssRoundup(Math.min((impact + exploitability) * (scope === "C" ? 1.08 : 1), 10));
}

export function normalizeSeverity(value, cvssScore = null, cvssVector = "") {
  const v = String(value == null ? "" : value).trim().toLowerCase();
  if (SEVERITY_ALIASES[v]) return SEVERITY_ALIASES[v];
  if (cvssScore != null) {
    const s = severityFromCvss(cvssScore);
    if (s) return s;
  }
  const numeric = parseFloat(v);
  if (!Number.isNaN(numeric) && /^[0-9.]+$/.test(v)) return severityFromCvss(numeric);
  // a CVSS vector, either passed explicitly or handed to us as the value itself
  for (const vec of [cvssVector, value]) {
    const s = severityFromCvss(cvssBaseScore(vec));
    if (s) return s;
  }
  return "";
}

export const severityRank = (v) => {
  const r = SEVERITY_RANK[normalizeSeverity(v)];
  return r === undefined ? 5 : r;
};
export const severityLabel = (v) => SEVERITY_LABEL[normalizeSeverity(v)] || "-";

export function maxSeverity(vulns) {
  let best = "";
  for (const v of vulns || []) {
    if (severityRank(v.severity) < severityRank(best)) best = normalizeSeverity(v.severity);
  }
  return best;
}

// retire.js and OSV write 999-style versions (2.999.999, 999.999.999) for "no fixed release".
const NO_FIX = /(?:^|\.)9{3,}(?:\.|$)/;

export function makeVuln(severity, cve, summary, opts = {}) {
  const sev = normalizeSeverity(severity, opts.cvssScore);
  return {
    severity: sev, severity_label: severityLabel(sev),
    cve: cve || "", summary: (summary || "").slice(0, 300),
    below: opts.below && !NO_FIX.test(opts.below) ? opts.below : "", atOrAbove: opts.atOrAbove || "",
    info: opts.info || "", source: opts.source || "", id: opts.id || "",
    cvss_score: opts.cvssScore == null ? null : opts.cvssScore,
    cvss_vector: opts.cvssVector || "",
  };
}

// ---------------------------------------------------------------- findings
/** Canonical name and version, for the libraries whose name or number needs both. Twin of core settle(). */
function settle(component, version) {
  let name = canon(component);
  if (name === "Angular" && (/^[01]\./.test(version) || (!version && (component || "").trim() === "angular"))) {
    name = "AngularJS";
  }
  if (name === "three.js" && /^[0-9]{2,3}(?:dev)?$/.test(version)) version = `0.${version.replace(/\D/g, "")}.0`;
  if (name === "React DOM") version = version.replace(/-next-[0-9a-f]+-[0-9]+$/, "");
  return [name, version];
}

export function finding(component, version, file, line, col, evidence, method, confidence) {
  const [name, ver] = settle(component, cleanVersion(version));
  return {
    component: name, version: ver,
    file, line, col, evidence, method, confidence, vulns: [],
  };
}

/**
 * All static detectors over one blob of text.
 * Mirrors jsinv_core.detect() step for step, in the same order.
 */
export function detect(text, path, { presence = true, scanLimit = DEFAULT_SCAN_LIMIT } = {}) {
  if (!text) return [];
  if (text.length > scanLimit) text = text.slice(0, scanLimit);
  const out = [];
  const add = (name, ver, pos, method, conf) => {
    const [line, col] = lineCol(text, pos);
    out.push(finding(name, ver, path, line, col, snippet(text, pos), method, conf));
  };

  // 1. library signatures. EVERY distinct version, not just the first match: a
  // concatenated vendor bundle routinely ships two copies of one library, and
  // taking only the first hid the vulnerable one entirely (R1).
  for (const [name, re] of SIG_COMPILED) {
    const versSeen = new Set();
    for (const m of allMatches(re, text)) {
      let ver;
      if (m.groups && "v" in m.groups) {
        ver = m.groups.v || (name === "three.js"
          ? resolveRef(text, m.groups.ref, m.index, "[0-9]{2,3}") : resolveRef(text, m.groups.ref, m.index));
        if (!ver) continue;
      } else {
        const groups = m.slice(1).filter(Boolean);
        ver = groups.length > 1 ? groups.join(".") : (groups[0] || "");
      }
      if (versSeen.has(ver)) continue;
      versSeen.add(ver);
      add(name, ver, m.index, "signature", ver ? "high" : "medium");
      if (versSeen.size >= MAX_SIG_VERSIONS) break;
    }
  }

  // 2. embedded package.json fragments, both key orders
  for (const m of allMatches(G.PKG_JSON, text)) add(m[1], m[2], m.index, "package.json", "high");
  for (const m of allMatches(G.PKG_JSON_REV, text)) add(m[2], m[1], m.index, "package.json", "high");

  for (const re of [G.PKG_PAIR, G.PKG_SHARE]) {
    for (const m of allMatches(re, text)) add(m[1], m[2], m.index, "package.json", "high");
  }

  // 3. runtime version registries (Lit and anything using the same idiom)
  for (const m of allMatches(G.REGISTRY, text)) {
    add(registryName(m[1]), m[2], m.index, "global-registry", "high");
  }

  // 4. version assigned onto a named global (Polymer.version, Quill.version, ...)
  for (const m of allMatches(G.GLOBAL_VERSION, text)) {
    const name = m[1];
    if (GENERIC_NAME_BLOCKLIST.has(name.toLowerCase())) continue;
    if (name === name.toUpperCase() && name.length > 12) continue;
    // Bootstrap 3 versions each of its parts (Affix.VERSION, Alert.VERSION); 'bs.affix' marks them
    add(text.includes("bs." + name.toLowerCase()) ? "Bootstrap" : name, m[2], m.index, "global-version", "high");
  }

  // 5. license banners, "Name v1.2.3"
  for (const m of allMatches(G.BANNER, text)) {
    let name = m[1].replace(/^[\s\-*/:]+|[\s\-*/:]+$/g, "");
    const first = (name.split(/\s+/)[0] || "").toLowerCase();
    if (name.toLowerCase() === "react") {
      const end = m.index + m[0].length, f = S.BANNER_FILE.exec(text.slice(end, end + 80));
      if (f) name = f[1];
    }
    if (name.length >= 2 && !GENERIC_NAME_BLOCKLIST.has(first) && /^[A-Za-z]/.test(name)) {
      add(name, m[2], m.index, "banner", "medium");
    }
  }

  // 6. bare banners, "Slick 1.8.1" with no v prefix
  for (const m of allMatches(G.BANNER_BARE, text)) {
    const name = m[1].replace(/^[\s\-*/:]+|[\s\-*/:]+$/g, "");
    const ver = m[2];
    const first = (name.split(/\s+/)[0] || "").toLowerCase();
    const major = parseInt(ver.split(".")[0], 10);
    if (Number.isNaN(major)) continue;
    if (!GENERIC_NAME_BLOCKLIST.has(first) && name.length >= 2 && major <= 999) {
      add(name, ver, m.index, "banner", "medium");
    }
  }

  // 7. pkg@version tokens (CDN paths, sourcemap paths, comments)
  for (const m of allMatches(G.NPM_AT, text)) {
    const name = m[1];
    const low = name.toLowerCase();
    if (GENERIC_NAME_BLOCKLIST.has(low)) continue;
    if (low.startsWith("http") || low.startsWith("www")) continue;
    if (name.includes("@") && !name.startsWith("@")) continue;
    add(name, m[2], m.index, "pkg@version", "medium");
  }

  // 8. internal brand markers - component identified, version usually absent (R2)
  for (const [name, re] of MARKER_COMPILED) {
    const m = re.exec(text);
    if (m) add(name, "", m.index, "marker", "medium");
  }

  // 9. presence only
  if (presence) {
    for (const [name, re] of PRESENCE_COMPILED) {
      const m = re.exec(text);
      if (m) add(name, "", m.index, "presence", "low");
    }
  }
  return out;
}

/** Version hints from the URL or filename itself. */
export function detectPath(url) {
  const out = [];
  if (!url) return out;
  const push = (c, v, ev, method, conf) =>
    out.push(finding(c, v, url, 1, 1, ev, method, conf));

  let m = S.CDNJS.exec(url);
  if (m) push(m[1], m[2], url.slice(0, 160), "cdn-path", "high");
  else {
    m = S.DIR_VER.exec(url);
    if (m) push(m[1], m[2], url.slice(0, 160), "cdn-path", "medium");
  }
  m = S.FILENAME_VER.exec(url);
  if (m) push(m[1], m[2], url.slice(0, 160), "filename", "medium");
  m = S.QS_VER.exec(url);
  if (m) {
    const base = url.split("?")[0].split("/").pop() || url;
    push("asset:" + base, m[1], url.slice(0, 160), "?ver=", "low");
  }
  for (const nm of allMatches(G.NODE_MODULES, url)) {
    push(nm[1].replace(/\\/g, "/"), "", url.slice(0, 160), "url:node_modules", "medium");
  }
  for (const nm of allMatches(G.NPM_AT, url)) {
    if (/unpkg\.com|jsdelivr\.net|esm\.sh|skypack|jspm/.test(url)) {
      push(nm[1], nm[2], url.slice(0, 160), "cdn-pkg@ver", "high");
    }
  }
  return out;
}

const GEN_PREFIX = /^\s*(?:powered|built|made|generated|created)\s+(?:by|with|using)\s+/i;
const GEN_STOP = /\s+v?\.?\d|\s+ver(?:sion)?\b|\s+[-|(\u2013]|[;,|(]/i;
/** "Powered by Slider Revolution 5.4.8.1 - ..." -> "Slider Revolution". Twin of core generator_name(). */
const generatorName = (content) => {
  const rest = String(content || "").replace(GEN_PREFIX, "").trim();
  let name = rest.split(GEN_STOP)[0].trim();
  if (!name || name.length > 40) name = rest.split(/\s+/)[0] || "";
  return name;
};

/** meta generator and ng-version, which only appear in HTML. */
export function detectHtmlExtras(body, url) {
  const out = [];
  if (!body) return out;
  for (const m of allMatches(G.META_GEN, body)) {
    const val = m[1];
    const mv = /([0-9]+(?:\.[0-9]+){0,3})/.exec(val);
    const [line, col] = lineCol(body, m.index);
    out.push(finding(generatorName(val), mv ? mv[1] : "", url, line, col,
      val.slice(0, 120), "meta-generator", "high"));
  }
  for (const m of allMatches(G.NG_VERSION, body)) {
    const [line, col] = lineCol(body, m.index);
    out.push(finding("Angular", m[1], url, line, col,
      "ng-version attribute", "html-attr", "high"));
  }
  return out;
}

/**
 * Sourcemaps are the best static inventory source: exact node_modules paths plus
 * the original un-minified source to fingerprint.
 * Returns { findings, sources: [[name, text], ...] } - the caller runs detect()
 * over each source so line numbers point into the original file.
 */
export function detectSourcemap(body, mapUrl, maxSources = 4000) {
  const out = [], sources = [];
  let sm;
  try {
    sm = JSON.parse(body);
  } catch {
    return { findings: out, sources };
  }
  if (!sm || typeof sm !== "object") return { findings: out, sources };
  const srcs = sm.sources || [], contents = sm.sourcesContent || [];
  const pkgs = new Map();
  for (const raw of srcs.slice(0, maxSources)) {
    const s = String(raw);
    for (const m of allMatches(G.NODE_MODULES, s)) {
      if (!pkgs.has(m[1].replace(/\\/g, "/"))) pkgs.set(m[1].replace(/\\/g, "/"), s);
    }
    const mv = S.NPM_AT.exec(s);
    if (mv) {
      out.push(finding(mv[1], mv[2], mapUrl, 1, 1, s.slice(0, 160), "map:source-path", "high"));
    }
  }
  for (const [pkg, example] of pkgs) {
    out.push(finding(pkg, "", mapUrl, 1, 1, example.slice(0, 160), "map:node_modules", "medium"));
  }
  for (let i = 0; i < Math.min(contents.length, maxSources); i++) {
    if (contents[i]) {
      sources.push([String(srcs[i] != null ? srcs[i] : `${mapUrl}#${i}`), contents[i]]);
    }
  }
  return { findings: out, sources };
}

/** Redirect targets declared inside a body (meta refresh, JS location). */
export function extractRedirects(body) {
  const out = new Set();
  if (!body) return out;
  for (const re of [G.META_REFRESH, G.META_REFRESH_REV, G.JS_REDIRECT, G.JS_REDIRECT_CALL]) {
    for (const m of allMatches(re, body)) {
      const t = (m[1] || "").trim();
      if (!t || t === "/" || /^(#|javascript:|data:|mailto:)/i.test(t)) continue;
      out.add(t);
    }
  }
  return out;
}

export function sourcemapUrl(body) {
  const m = S.SOURCEMAP.exec(body || "");
  return m && !m[1].startsWith("data:") ? m[1] : null;
}

/** Runtime components captured by collector.js in the page (R3). */
export function detectRuntime(data, label) {
  const findings = [], urls = [];
  if (!data || typeof data !== "object") return { findings, urls };
  const page = label || data.url || "browser";
  for (const c of data.components || []) {
    const name = (c && c.name ? String(c.name) : "").trim();
    if (!name) continue;
    const ver = cleanVersion(c.version || "");
    findings.push(finding(name, ver, `${page} [browser runtime]`, 1, 1,
      c.source || "runtime read", "runtime", ver ? "high" : "medium"));
  }
  for (const u of data.scripts || []) {
    if (typeof u === "string" && u.startsWith("http")) urls.push(u);
  }
  return { findings, urls };
}

// ---------------------------------------------------------------- rollup
const CONFIDENCE_ORDER = { high: 0, medium: 1, low: 2 };
const METHOD_RANK = {
  runtime: 0, "package.json": 0, "retire:hash": 0, "global-registry": 1,
  signature: 1, "retire:content": 1, "global-version": 1,
  "map:source-path": 2, "cdn-path": 2, banner: 3,
};

/** Group into one row per (component, version), best location first. */
export function consolidate(findings, { collapse = true } = {}) {
  const groups = new Map();
  for (const f of findings) {
    const name = canon(f.component);
    const key = `${name.toLowerCase()}@${f.version}`;
    let g = groups.get(key);
    if (!g) {
      g = {
        component: name, version: f.version, confidence: f.confidence,
        methods: new Set(), locations: [], vulns: [], origins: new Set(),
      };
      groups.set(key, g);
    }
    g.methods.add(f.method);
    g.origins.add(f.origin || "static");
    if (CONFIDENCE_ORDER[f.confidence] < CONFIDENCE_ORDER[g.confidence]) {
      g.confidence = f.confidence;
    }
    if (g.locations.length < 300) {
      g.locations.push({
        file: f.file, line: f.line, col: f.col,
        evidence: f.evidence, method: f.method,
      });
    }
    for (const v of f.vulns || []) {
      if (!g.vulns.some((x) => x.cve === v.cve && x.id === v.id)) g.vulns.push(v);
    }
  }

  const rows = [...groups.values()];
  const versioned = new Set();
  for (const g of rows) {
    g.locations.sort((a, b) =>
      (METHOD_RANK[a.method] ?? 5) - (METHOD_RANK[b.method] ?? 5));
    if (g.version) {
      versioned.add(g.component.toLowerCase());
      versioned.add(g.component.toLowerCase().replace(".js", "").replace(/ /g, ""));
    }
  }
  // A component pinned to a version somewhere makes its version-less duplicate noise.
  const kept = rows.filter((g) => {
    if (!collapse || g.version) return true;
    const base = g.component.toLowerCase();
    return !(versioned.has(base) || versioned.has(base.replace(".js", "").replace(/ /g, "")));
  });
  kept.sort((a, b) =>
    a.component.toLowerCase().localeCompare(b.component.toLowerCase()) ||
    verCmp(a.version || "0", b.version || "0"));
  return kept;
}

export function filterRows(rows, { minConfidence = "low", onlyVersioned = false } = {}) {
  return rows.filter((r) =>
    CONFIDENCE_ORDER[r.confidence] <= CONFIDENCE_ORDER[minConfidence] &&
    (!onlyVersioned || r.version));
}
