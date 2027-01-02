// vulndb.js - vulnerability databases and severity merging.
//
// Mirrors jsinv_core.py's RetireDB / OsvDB / SnykDB / VulnStore so the browser
// extension reports the same severities as the CLI and the Burp extension.
//
// Severity is normalised to Critical / High / Medium / Low across every source:
// retire.js says "high", the GitHub Advisory Database (via OSV) says "MODERATE",
// Snyk says "critical", and some records carry only a CVSS score. Where two
// sources disagree the HIGHER severity wins - under-reporting severity in a
// pentest report is the worse error.
//
// Snyk's database is proprietary and not publicly downloadable, so none ships
// here: SnykDB ingests output you generate yourself with `snyk test --json`.

import { npmName, verGe, verLt, verCmp, makeVuln, normalizeSeverity, severityRank,
  severityLabel, cvssBaseScore, finding, lineCol, snippet, MAX_SIG_VERSIONS } from "./detect.js";
import { RE } from "./rules.js";

const HASHISH = new RegExp(RE.RE_HASHISH.src);

const VER_TOKEN = "§§version§§";

/** retire.js jsrepository JSON: extra signatures plus CVE mapping. */
/** SHA-1 of the UTF-8 text, hex. Synchronous because scan() is; only used for
 *  retire.js's handful of hash-identified files. Checked against a known digest in tests. */
export function sha1Hex(text) {
  const b = new TextEncoder().encode(text), n = b.length;
  const words = new Uint32Array(((n + 8 >> 6) + 1) * 16);
  for (let i = 0; i < n; i++) words[i >> 2] |= b[i] << (24 - (i & 3) * 8);
  words[n >> 2] |= 0x80 << (24 - (n & 3) * 8);
  words[words.length - 1] = n * 8;
  words[words.length - 2] = Math.floor(n / 0x20000000);
  let [a0, b0, c0, d0, e0] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  const w = new Uint32Array(80), rol = (x, s) => (x << s) | (x >>> (32 - s));
  for (let o = 0; o < words.length; o += 16) {
    for (let t = 0; t < 80; t++) w[t] = t < 16 ? words[o + t] : rol(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);
    let [a, bb, c, d, e] = [a0, b0, c0, d0, e0];
    for (let t = 0; t < 80; t++) {
      const f = t < 20 ? (bb & c) | (~bb & d) : t < 40 || t >= 60 ? bb ^ c ^ d : (bb & c) | (bb & d) | (c & d);
      const k = t < 20 ? 0x5a827999 : t < 40 ? 0x6ed9eba1 : t < 60 ? 0x8f1bbcdc : 0xca62c1d6;
      const tmp = (rol(a, 5) + f + e + k + w[t]) >>> 0;
      e = d; d = c; c = rol(bb, 30); bb = a; a = tmp;
    }
    a0 = (a0 + a) >>> 0; b0 = (b0 + bb) >>> 0; c0 = (c0 + c) >>> 0; d0 = (d0 + d) >>> 0; e0 = (e0 + e) >>> 0;
  }
  return [a0, b0, c0, d0, e0].map((x) => (x >>> 0).toString(16).padStart(8, "0")).join("");
}

export class RetireDB {
  constructor(data) {
    this.data = {};
    this.filecontent = [];
    this.filename = [];
    this.uri = [];
    this.replace = [];
    this.hashes = new Map();
    this.funcs = []; // [name, [js expressions]]: retire.js's in-page version reads
    this.index = new Map();
    this.npm = new Map();
    this.count = 0;
    for (const [name, entry] of Object.entries(data || {})) {
      if (name.startsWith("-")) continue;
      this.data[name] = entry;
      this.count++;
      for (const v of RetireDB.variants(name)) {
        if (!this.index.has(v)) this.index.set(v, name);
      }
      if (entry.npmname && !data[entry.npmname] && !this.npm.has(entry.npmname)) this.npm.set(entry.npmname, name);
      const ex = entry.extractors || {};
      for (const [key, bucket] of [["filecontent", this.filecontent],
                                   ["filename", this.filename], ["uri", this.uri]]) {
        for (const pat of ex[key] || []) {
          // File content is matched with case, as retire.js does: its patterns rely on it.
          const re = key === "filecontent" ? RetireDB.compile(pat, "g")
            : RetireDB.compile(key === "filename" ? `^(?:${pat})$` : pat, "i");
          if (re) bucket.push([name, re]);
        }
      }
      // filecontentreplace: "/regex/$1.$2/" builds the version from several groups.
      for (const spec of ex.filecontentreplace || []) {
        const m = /^\/(.*[^\\])\/([^/]+)\/$/s.exec(spec);
        const re = m && RetireDB.compile(m[1], "g");
        if (re) this.replace.push([name, re, m[2]]);
      }
      for (const [h, ver] of Object.entries(ex.hashes || {})) this.hashes.set(h.toLowerCase(), [name, ver]);
      if ((ex.func || []).length) this.funcs.push([name, ex.func.filter((f) => typeof f === "string")]);
    }
  }

  static variants(name) {
    const n = name.trim().toLowerCase();
    // retire.js drops the dot in ".js": Prototype.js is "prototypejs" there.
    return new Set([n, n.replace(/\.js/g, ""), n.replace(/\.js/g, "js"), n.replace(/ /g, "-"),
                    n.replace(/ /g, ""), n.replace(/-/g, ""), n.replace(/_/g, "-")]
      .filter(Boolean));
  }

  static compile(pattern, flags) {
    try {
      return new RegExp(pattern.split(VER_TOKEN).join("([0-9][0-9a-z_.\\-]+)"), flags);
    } catch {
      return null; // retire ships a few patterns JS cannot compile; skip them
    }
  }

  /** Map a display name (Lodash, jQuery Migrate) onto a retire.js key. */
  resolve(name) {
    if (this.data[name]) return name;
    for (const v of RetireDB.variants(name)) {
      if (this.index.has(v)) return this.index.get(v);
    }
    return this.npm.get(npmName(name)) || null;
  }

  vulnsFor(component, version) {
    const key = this.resolve(component);
    const entry = key ? this.data[key] : null;
    if (!entry || !version) return [];
    const out = [];
    for (const v of entry.vulnerabilities || []) {
      const below = v.below, above = v.atOrAbove;
      if (below && !verLt(version, below)) continue;
      if (above && !verGe(version, above)) continue;
      if ((v.excludes || []).includes(version)) continue;
      const ident = v.identifiers || {};
      out.push(makeVuln(v.severity, (ident.CVE || []).join(", "),
        ident.summary || ident.bug || "", {
          below: below || "", atOrAbove: above || "",
          info: (v.info || [""])[0], source: "retire", id: ident.githubID || (ident.retid ? `retire.js #${ident.retid}` : ident.issue ? `issue #${ident.issue}` : ""),
        }));
    }
    return out;
  }

  /** retire.js content/filename/uri signatures, used as extra detection. */
  scan(url, body) {
    const out = [];
    const add = (...f) => out.push(finding(...f));
    if (body) {
      if (this.hashes.size) {                       // of the file as served: before the LF change below
        const sha1 = sha1Hex(body), hit = this.hashes.get(sha1);
        if (hit) add(hit[0], hit[1], url, 1, 1, `sha1=${sha1}`, "retire:hash", "high");
      }
      body = body.replace(/\r\n/g, "\n");          // retire.js patterns expect LF
      for (const [name, re, tmpl] of [...this.filecontent.map((r) => [...r, "$1"]), ...this.replace]) {
        const seen = new Set();
        // every copy in the file, not only the first: the second may be the old one
        for (const m of body.matchAll(re)) {
          const ver = tmpl.replace(/\$(\d)/g, (_, g) => m[g] || "");
          if (seen.has(ver)) continue;
          seen.add(ver);
          const [line, col] = lineCol(body, m.index);
          add(name, ver, url, line, col, snippet(body, m.index), "retire:content", ver ? "high" : "medium");
          if (seen.size >= MAX_SIG_VERSIONS) break;
        }
      }
    }
    const base = (url || "").split("?")[0].split("/").pop() || "";
    for (const [rules, text, method] of [[this.filename, base, "retire:filename"], [this.uri, url || "", "retire:uri"]]) {
      for (const [name, re] of rules) {
        const m = re.exec(text);
        // jquery-3f4a5b6c.js carries a build hash, not a version (retire.js has the same guard)
        if (m && !HASHISH.test(m[1] || "")) {
          add(name, m[1] || "", url, 1, 1, text.slice(0, 160), method, m[1] ? "high" : "low");
        }
      }
    }
    return out;
  }
}

/**
 * OSV.dev data (Google Open Source Vulnerabilities; aggregates GHSA).
 * Free, no authentication, and bulk-downloadable:
 *   curl -sO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
 */
export class OsvDB {
  constructor(records) {
    this.byPackage = new Map();
    this.count = 0;
    if (Array.isArray(records)) for (const r of records) this.addRecord(r);
    else if (records && records.vulns) for (const r of records.vulns) this.addRecord(r);
    else if (records) this.addRecord(records);
  }

  /**
   * Shrink an OSV record to what severity lookup actually needs.
   *
   * The published archives carry long `details` markdown, references, credits and
   * non-npm ecosystems. Keeping all of that would put hundreds of megabytes into
   * IndexedDB and make every service-worker wake-up slow. Pruning on import takes
   * a ~20,000-advisory npm archive down to a few megabytes.
   * Returns null when the record affects no npm package.
   */
  static compact(rec) {
    if (!rec || typeof rec !== "object" || !rec.id) return null;
    // MAL- records are malicious packages squatting a name; a page global called "esri"
    // is not one of them. A withdrawn advisory is a retraction or a duplicate.
    if (String(rec.id).startsWith("MAL-") || rec.withdrawn) return null;
    const affected = [];
    for (const aff of rec.affected || []) {
      const pkg = aff.package || {};
      const eco = (pkg.ecosystem || "").toLowerCase();
      if (!pkg.name || (eco && eco !== "npm")) continue;
      const ranges = [];
      for (const rng of aff.ranges || []) {
        const events = (rng.events || []).filter((e) =>
          "introduced" in e || "fixed" in e || "last_affected" in e);
        if (events.length) ranges.push({ type: rng.type, events });
      }
      const entry = { package: { name: pkg.name, ecosystem: "npm" } };
      if (ranges.length) entry.ranges = ranges;
      // Keep the version list whenever there is no range to match on, however
      // long it is. Dropping it past 400 left records with neither ranges nor
      // versions: stored, counted in the import total, and unable to ever match.
      if (Array.isArray(aff.versions) && (!ranges.length || aff.versions.length <= 400)) {
        entry.versions = aff.versions;
      }
      affected.push(entry);
    }
    if (!affected.length) return null;
    const dbs = rec.database_specific || {};
    const out = {
      id: rec.id,
      aliases: (rec.aliases || []).filter((a) => String(a).startsWith("CVE-")),
      summary: (rec.summary || rec.details || "").slice(0, 240),
      affected,
    };
    if (dbs.severity) out.database_specific = { severity: dbs.severity };
    const cvss = (rec.severity || []).find((x) => (x.type || "").toUpperCase().startsWith("CVSS"));
    if (cvss) out.severity = [{ type: cvss.type, score: cvss.score }];
    return out;
  }

  addRecord(rec) {
    // checked here too: a database saved by an older version still holds the MAL- records
    if (!rec || typeof rec !== "object" || !rec.id || String(rec.id).startsWith("MAL-") || rec.withdrawn) return;
    for (const aff of rec.affected || []) {
      const pkg = aff.package || {};
      const name = pkg.name;
      const eco = (pkg.ecosystem || "").toLowerCase();
      if (!name || (eco && eco !== "npm")) continue;
      const key = name.toLowerCase();
      if (!this.byPackage.has(key)) this.byPackage.set(key, []);
      this.byPackage.get(key).push([rec, aff]);
      this.count++;
    }
  }

  /** True if `version` falls inside this affected range. */
  static affects(aff, version) {
    const versions = aff.versions || [];
    if (versions.length && versions.includes(version)) return true;
    const ranges = aff.ranges || [];
    if (!ranges.length) return versions.length ? versions.includes(version) : false;
    for (const rng of ranges) {
      const type = (rng.type || "").toUpperCase();
      if (type && type !== "SEMVER" && type !== "ECOSYSTEM") continue;
      // one range can open and close more than once; the npm export lists events in version order
      const events = rng.events || [];
      let hit = !events.some((ev) => "introduced" in ev);
      for (const ev of events) {
        if ("introduced" in ev) hit = hit || ev.introduced === "0" || verGe(version, ev.introduced);
        if ("fixed" in ev && verGe(version, ev.fixed)) hit = false;
        // A string compare of the keys put 2.29.10 below 2.29.9 ("1" < "9").
        if ("last_affected" in ev && verCmp(version, ev.last_affected) > 0) hit = false;
      }
      if (hit) return true;
    }
    return false;
  }

  static severityOf(rec) {
    const dbs = rec.database_specific || {};
    let score = null, vector = "";
    for (const s of rec.severity || []) {
      if ((s.type || "").toUpperCase().startsWith("CVSS")) {
        vector = s.score || "";
        break;
      }
    }
    for (const key of ["cvss_score", "score"]) {
      if (typeof dbs[key] === "number") {
        score = dbs[key];
        break;
      }
    }
    if (score == null && vector) score = cvssBaseScore(vector);
    return [normalizeSeverity(dbs.severity, score, vector), score, vector];
  }

  /** The first fix above this version: 4.1.0 needs 4.3.1, not the 3.x branch's 3.4.1. */
  static fixedVersion(aff, version) {
    for (const rng of aff.ranges || []) {
      for (const ev of rng.events || []) if ("fixed" in ev && verLt(version, ev.fixed)) return ev.fixed;
    }
    return "";
  }

  vulnsFor(component, version) {
    if (!version) return [];
    const entries = this.byPackage.get(npmName(component).toLowerCase()) || [];
    const out = [], seen = new Set();
    for (const [rec, aff] of entries) {
      if (seen.has(rec.id) || !OsvDB.affects(aff, version)) continue;
      seen.add(rec.id);
      const [sev, score, vector] = OsvDB.severityOf(rec);
      const cves = (rec.aliases || []).filter((a) => String(a).startsWith("CVE-"));
      out.push(makeVuln(sev, cves.join(", "), rec.summary || rec.details || "", {
        below: OsvDB.fixedVersion(aff, version), source: "osv", id: rec.id,
        cvssScore: score, cvssVector: vector,
      }));
    }
    return out;
  }
}

/**
 * Snyk data. Snyk's database is proprietary and NOT publicly downloadable, so
 * nothing is bundled. Supported inputs, all generated with your own Snyk access:
 *   - `snyk test --json > snyk.json`
 *   - a Snyk API response ({vulnerabilities: [...]})
 *   - a hand-maintained {package: [vulns]} map
 */
export class SnykDB {
  constructor(data) {
    this.byPackage = new Map();
    this.count = 0;
    if (data) this.ingest(data);
  }

  ingest(data) {
    let records = [];
    if (Array.isArray(data)) {
      records = data;
    } else if (data && typeof data === "object") {
      if (Array.isArray(data.vulnerabilities)) records = data.vulnerabilities;
      else if (data.issues && Array.isArray(data.issues.vulnerabilities)) {
        records = data.issues.vulnerabilities;
      } else {
        for (const [pkg, list] of Object.entries(data)) {
          if (Array.isArray(list)) for (const v of list) this.add(pkg, v);
        }
        return this.count;
      }
    }
    for (const v of records) {
      const pkg = v.packageName || v.package || v.moduleName || "";
      if (pkg) this.add(pkg, v);
    }
    return this.count;
  }

  add(pkg, v) {
    const key = String(pkg).toLowerCase();
    if (!this.byPackage.has(key)) this.byPackage.set(key, []);
    this.byPackage.get(key).push(v);
    this.count++;
  }

  /** Snyk records carry semver ranges; support the common simple forms. */
  static versionAffected(v, version) {
    const rng = v.semver || {};
    let specs = rng && typeof rng === "object" ? rng.vulnerable : null;
    if (typeof specs === "string") specs = [specs];
    if (!specs || !specs.length) {
      const fixed = v.fixedIn || [];
      // Neither a range nor a fixed version: the record cannot say which versions
      // are affected. Claiming "all of them" put a false Critical in front of a
      // client, which costs more than a missed Low.
      return fixed.length ? fixed.some((f) => verLt(version, f)) : false;
    }
    for (const spec of specs) {
      let ok = true;
      for (const part of String(spec).trim().split(/\s+/)) {
        const m = /^(<=|>=|<|>|=)?\s*v?([0-9][\w.\-+]*)$/.exec(part);
        if (!m) { ok = false; break; }
        const op = m[1] || "=", ref = m[2];
        const c = verCmp(version, ref);
        if (op === "<" && !(c < 0)) ok = false;
        else if (op === "<=" && c > 0) ok = false;
        else if (op === ">" && !(c > 0)) ok = false;
        else if (op === ">=" && !(c >= 0)) ok = false;
        else if (op === "=" && c !== 0) ok = false;
        if (!ok) break;
      }
      if (ok) return true;
    }
    return false;
  }

  vulnsFor(component, version) {
    if (!version) return [];
    const entries = this.byPackage.get(npmName(component).toLowerCase()) || [];
    const out = [];
    for (const v of entries) {
      if (!SnykDB.versionAffected(v, version)) continue;
      const ident = v.identifiers || {};
      const fixed = (v.fixedIn || []).slice().sort(verCmp);
      out.push(makeVuln(v.severity, (ident.CVE || []).join(", "),
        v.title || v.description || "", {
          below: fixed[0] || "", info: v.url || "", source: "snyk",
          id: v.id || "", cvssScore: v.cvssScore,
        }));
    }
    return out;
  }
}

/**
 * Merges several databases behind one lookup, de-duplicated by CVE (falling back
 * to the advisory id). On a severity disagreement the higher rating wins.
 */
export class VulnStore {
  constructor() {
    this.sources = [];
  }

  add(label, db) {
    if (db) this.sources.push([label, db]);
    return this;
  }

  get size() {
    return this.sources.length;
  }

  labels() {
    return this.sources.map(([l]) => l);
  }

  /** retire.js signatures contribute detection, not just severity. */
  scanSignatures(url, body) {
    const out = [];
    for (const [, db] of this.sources) {
      if (typeof db.scan === "function") {
        try {
          out.push(...db.scan(url, body));
        } catch { /* a malformed DB must not break scanning */ }
      }
    }
    return out;
  }

  vulnsFor(component, version) {
    const merged = new Map();
    for (const [label, db] of this.sources) {
      let found = [];
      try {
        found = db.vulnsFor(component, version) || [];
      } catch {
        continue;
      }
      for (const raw of found) {
        const v = { ...raw, source: raw.source || label };
        // Key on the FIRST CVE, not the joined string: one source listing
        // "CVE-A, CVE-B" and another listing "CVE-A" are the same advisory and
        // must not produce two rows.
        const cves = (v.cve || "").split(",").map((c) => c.trim().toUpperCase()).filter(Boolean);
        const key = cves[0] || `id:${v.id || (v.summary || "").slice(0, 40)}`;
        const prev = merged.get(key);
        if (!prev) {
          merged.set(key, v);
          continue;
        }
        if (severityRank(v.severity) < severityRank(prev.severity)) {
          prev.severity = v.severity;
          prev.severity_label = severityLabel(v.severity);
        }
        if (!prev.below && v.below) prev.below = v.below;
        if (!prev.summary && v.summary) prev.summary = v.summary;
        if ((v.cve || "").length > (prev.cve || "").length) prev.cve = v.cve;
        const srcs = new Set([...(prev.source || "").split("+"), v.source].filter(Boolean));
        prev.source = [...srcs].sort().join("+");
      }
    }
    return [...merged.values()].sort((a, b) =>
      severityRank(a.severity) - severityRank(b.severity) ||
      (a.cve || "").localeCompare(b.cve || ""));
  }
}
