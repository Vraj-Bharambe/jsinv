package jsinv.engine;

import java.io.File;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Pattern;

/** CSV, Markdown, JSON and SBOM output: ports of the core's csv_document, render_markdown, rows_to_json and cyclonedx. */
public final class Report {
    private static final Pattern CTRL = Pattern.compile("[\\r\\n\\t]+");
    private static final Pattern BREAKS = Pattern.compile("[\\r\\n]+");
    private static final Pattern SPACES = Pattern.compile("\\s{2,}");

    private Report() {
    }

    public static Comparator<Row> ORDER = (a, b) -> {
        int c = a.component.toLowerCase().compareTo(b.component.toLowerCase());
        return c != 0 ? c : Core.compareVersions(a.version.isEmpty() ? "0" : a.version, b.version.isEmpty() ? "0" : b.version);
    };

    static String cleanCell(String s, int limit) {
        s = CTRL.matcher(s == null ? "" : s).replaceAll(" ");
        s = s.replace("|", "/").replace("`", "'");
        s = SPACES.matcher(s).replaceAll(" ").strip();
        if (s.length() > limit) s = s.substring(0, Math.max(4, limit - 3)) + "...";
        return s;
    }

    static String csvText(String s, int limit) {
        s = BREAKS.matcher(s == null ? "" : s).replaceAll(" ").strip();
        return s.length() > limit ? s.substring(0, Math.max(4, limit - 3)) + "..." : s;
    }

    /** Neutralise spreadsheet formulas: names and evidence come from the target. */
    static String csvSafe(String v) {
        if (v != null && !v.isEmpty() && !v.equals("-") && "=+-@\t\r".indexOf(v.charAt(0)) >= 0) return "'" + v;
        return v;
    }

    static String csvLine(List<Object> cells) {
        List<String> out = new ArrayList<>();
        for (Object o : cells) {
            String c = o == null ? "" : (o instanceof Number ? o.toString() : csvSafe(o.toString()));
            if (c.contains(",") || c.contains("\"") || c.contains("\r") || c.contains("\n") || !c.equals(c.strip())) {
                c = "\"" + c.replace("\"", "\"\"") + "\"";
            }
            out.add(c);
        }
        return String.join(",", out);
    }

    static String mdText(String s, int limit) {
        s = cleanCell(s, limit).replace("\\", "\\\\");
        for (String ch : new String[]{"*", "_", "[", "]", "#"}) s = s.replace(ch, "\\" + ch);
        return s.replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String join(TreeSet<String> s) {
        return String.join(", ", s);
    }

    /** The whole CSV export with CRLF line ends; write it as UTF-8 with a BOM. */
    public static String csvDocument(List<Row> rows) {
        StringBuilder b = new StringBuilder();
        b.append(csvLine(List.of("component", "version", "confidence", "detected_via", "discovered_by",
                "hits", "file", "line", "col", "evidence", "cves", "severity",
                "max_severity", "fixed_in", "vuln_sources"))).append("\r\n");
        for (Row r : rows) {
            List<String> cves = new ArrayList<>();
            TreeSet<String> sevs = new TreeSet<>(Comparator.comparingInt(Core::severityRank));
            TreeSet<String> srcs = new TreeSet<>(), fixed = new TreeSet<>();
            for (Map<String, Object> v : r.vulns) {
                if (Json.truthy(v.get("cve"))) cves.add(Json.str(v.get("cve")));
                if (Json.truthy(v.get("severity"))) sevs.add(Json.str(v.get("severity")));
                if (Json.truthy(v.get("source"))) srcs.add(Json.str(v.get("source")));
                if (Json.truthy(v.get("below"))) fixed.add(Json.str(v.get("below")));
            }
            List<String> sevLabels = new ArrayList<>();
            for (String s : sevs) sevLabels.add(Core.severityLabel(s));
            String top = r.vulns.isEmpty() ? "" : Core.severityLabel(r.maxSeverity());
            TreeSet<String> origins = r.origins.isEmpty() ? new TreeSet<>(List.of("static")) : r.origins;
            for (Map<String, Object> loc : r.locations) {
                List<Object> cells = new ArrayList<>();
                cells.add(r.component);
                cells.add(r.version);
                cells.add(r.confidence);
                cells.add(Json.str(loc.get("method")));
                cells.add(join(origins));
                cells.add(r.locations.size());
                cells.add(Core.shortLocation(loc, true));
                cells.add(loc.get("line"));
                cells.add(loc.get("col"));
                cells.add(csvText(Json.str(loc.get("evidence")), 300));
                cells.add(String.join("; ", cves));
                cells.add(String.join("; ", sevLabels));
                cells.add(top);
                cells.add(String.join("; ", fixed));
                cells.add(String.join("; ", srcs));
                b.append(csvLine(cells)).append("\r\n");
            }
        }
        return b.toString();
    }

    public static String renderMarkdown(List<Row> rows, List<String[]> meta) {
        List<Row> vuln = new ArrayList<>();
        for (Row r : rows) if (!r.vulns.isEmpty()) vuln.add(r);
        List<String> out = new ArrayList<>(List.of("# Client-side component inventory", "", "| | |", "|---|---|"));
        for (String[] m : meta) out.add("| " + m[0] + " | " + mdText(m[1], 300) + " |");
        out.add("| Components identified | " + rows.size() + " |");
        out.add("| Known-vulnerable | " + vuln.size() + " |");
        out.add("");
        out.add("## 1. Component inventory");
        out.add("");
        out.add("| # | Component | Version | Confidence | Detected via | Hits | Location |");
        out.add("|---:|---|---|---|---|---:|---|");
        for (int i = 0; i < rows.size(); i++) {
            Row r = rows.get(i);
            out.add(String.format("| %d | %s%s | `%s` | %s | %s | %d | `%s` |", i + 1, mdText(r.component, 48),
                    r.vulns.isEmpty() ? "" : " **!**", cleanCell(r.version.isEmpty() ? "-" : r.version, 24),
                    mdText(r.confidence, 12), mdText(join(r.methods), 36), r.locations.size(),
                    cleanCell(Core.shortLocation(r.locations.get(0), false), 70)));
        }
        out.add("");
        out.add("*Rows marked **!** have known vulnerabilities (section 2). Confidence: "
                + "high = exact match (runtime read, package.json, hash or library version "
                + "constant); medium = banner, brand marker or path; low = presence only. An "
                + "empty version means the component was identified but ships no version "
                + "string - normal for production builds.*");
        out.add("");
        if (!vuln.isEmpty()) {
            out.add("## 2. Components with known vulnerabilities");
            out.add("");
            out.add("| Component | Version | Severity | CVE | Summary | Fixed in | File |");
            out.add("|---|---|---|---|---|---|---|");
            for (Row r : vuln) {
                for (Map<String, Object> v : r.vulns) {
                    String id = Json.truthy(v.get("cve")) ? Json.str(v.get("cve")) : (Json.truthy(v.get("id")) ? Json.str(v.get("id")) : "-");
                    out.add(String.format("| %s | `%s` | %s | %s | %s | %s | `%s` |", mdText(r.component, 40),
                            cleanCell(r.version, 24), Core.severityLabel(v.get("severity")), mdText(id, 40),
                            mdText(Json.truthy(v.get("summary")) ? Json.str(v.get("summary")) : "-", 130),
                            mdText(Json.truthy(v.get("below")) ? Json.str(v.get("below")) : "-", 30),
                            cleanCell(Core.shortLocation(r.locations.get(0), true), 90)));
                }
            }
            out.add("");
        }
        out.add("## " + (vuln.isEmpty() ? 2 : 3) + ". Evidence");
        out.add("");
        for (Row r : rows) {
            String ver = mdText(r.version, 40);
            out.add("### " + mdText(r.component, 80) + " " + (ver.isEmpty() ? "(version unknown)" : ver));
            out.add("");
            int max = 5;
            for (int k = 0; k < Math.min(max, r.locations.size()); k++) {
                Map<String, Object> loc = r.locations.get(k);
                out.add("- `" + cleanCell(Core.shortLocation(loc, true), 200) + "`");
                out.add("  - method: " + mdText(Json.str(loc.get("method")), 40));
                if (Json.truthy(loc.get("evidence"))) out.add("  - evidence: `" + cleanCell(Json.str(loc.get("evidence")), 160) + "`");
            }
            int extra = r.locations.size() - max;
            if (extra > 0) out.add("- _... and " + extra + " more location(s); see the JSON or CSV output_");
            out.add("");
        }
        return String.join("\n", out);
    }

    public static List<Object> rowsToJson(List<Row> rows) {
        List<Object> out = new ArrayList<>();
        for (Row r : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("component", r.component);
            m.put("version", r.version);
            m.put("confidence", r.confidence);
            m.put("methods", new ArrayList<>(r.methods));
            m.put("discovered_by", new ArrayList<>(r.origins.isEmpty() ? new TreeSet<>(List.of("static")) : r.origins));
            m.put("hit_count", r.locations.size());
            m.put("locations", r.locations);
            m.put("max_severity", Core.severityLabel(r.maxSeverity()));
            m.put("vulnerabilities", r.vulns);
            out.add(m);
        }
        return out;
    }

    // Ports of npm_purl and cyclonedx in jsinv_core.py; tests/engine-parity.mjs compares them.
    private static final Set<String> NPM_METHODS = Set.of(
            "package.json", "cdn-pkg@ver", "map:source-path", "map:node_modules", "url:node_modules");
    private static final Pattern NPM_PURL = Pattern.compile("(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*");
    private static final Pattern PURL_VERSION = Pattern.compile("[0-9A-Za-z.+~_-]*");

    /** Package URL, or "" when the npm name would be a guess. */
    static String npmPurl(Row r) {
        String comp = r.component.strip();
        if (!Rules.NPM_NAMES.containsKey(comp.toLowerCase()) && !comp.startsWith("@")
                && r.methods.stream().noneMatch(NPM_METHODS::contains)) return "";
        String name = Core.npmName(comp).toLowerCase();
        if (!NPM_PURL.matcher(name).matches() || !PURL_VERSION.matcher(r.version).matches()) return "";
        return "pkg:npm/" + name.replace("@", "%40") + (r.version.isEmpty() ? "" : "@" + r.version.replace("+", "%2B"));
    }

    /** The inventory as a CycloneDX 1.6 SBOM, with its known vulnerabilities. */
    public static Map<String, Object> cyclonedx(List<Row> rows, String target) {
        List<Object> components = new ArrayList<>(), refs = new ArrayList<>(), vulns = new ArrayList<>();
        for (Row r : rows) {
            String ref = r.component + "@" + r.version;
            refs.add(ref);
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("type", r.component.startsWith("asset:") ? "file" : "library");
            c.put("bom-ref", ref);
            c.put("name", r.component);
            if (!r.version.isEmpty()) c.put("version", r.version);
            String purl = npmPurl(r);
            if (!purl.isEmpty()) c.put("purl", purl);
            c.put("properties", List.of(Map.of("name", "jsinv:confidence", "value", r.confidence)));
            List<Object> seen = new ArrayList<>();
            for (Map<String, Object> loc : r.locations) {
                Map<String, Object> o = new LinkedHashMap<>();
                o.put("location", Json.str(loc.get("file")));
                if (Json.truthy(loc.get("line"))) o.put("line", loc.get("line"));
                o.put("additionalContext", Json.str(loc.get("method")));
                seen.add(o);
            }
            c.put("evidence", Map.of("occurrences", seen));
            components.add(c);
            for (Map<String, Object> v : r.vulns) {
                // one advisory can name several CVEs; an importer needs one id per entry
                List<String> ids = new ArrayList<>();
                for (String x : Json.str(v.get("cve")).split(",")) if (!x.isBlank()) ids.add(x.strip());
                if (ids.isEmpty()) ids.add(Json.str(v.get("id")));
                for (String id : ids) {
                    Map<String, Object> e = new LinkedHashMap<>();
                    if (!id.isEmpty()) e.put("id", id);
                    if (Json.truthy(v.get("source"))) e.put("source", Map.of("name", v.get("source")));
                    e.put("ratings", List.of(Map.of("severity", Json.truthy(v.get("severity")) ? v.get("severity") : "unknown")));
                    if (Json.truthy(v.get("summary"))) e.put("description", v.get("summary"));
                    if (Json.truthy(v.get("below"))) e.put("recommendation", "Upgrade to " + v.get("below") + " or later");
                    String info = Json.str(v.get("info"));
                    if (info.startsWith("https://") || info.startsWith("http://")) e.put("advisories", List.of(Map.of("url", info)));
                    e.put("affects", List.of(Map.of("ref", ref)));
                    vulns.add(e);
                }
            }
        }
        Map<String, Object> bom = new LinkedHashMap<>();
        bom.put("$schema", "http://cyclonedx.org/schema/bom-1.6.schema.json");
        bom.put("bomFormat", "CycloneDX");
        bom.put("specVersion", "1.6");
        bom.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        bom.put("version", 1);
        bom.put("metadata", Map.of(
                "timestamp", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(),
                "tools", Map.of("components", List.of(
                        Map.of("type", "application", "name", "jsinv", "version", Rules.CORE_VERSION))),
                "component", Map.of("type", "application", "bom-ref", "target", "name", target)));
        bom.put("components", components);
        bom.put("dependencies", List.of(Map.of("ref", "target", "dependsOn", refs)));
        bom.put("vulnerabilities", vulns);
        return bom;
    }

    /** One line per vulnerability source for a report header: name, size and file date. */
    public static String describeDatabases(VulnStore store) {
        Map<String, String> names = Map.of("retire", "retire.js", "osv", "OSV", "snyk", "Snyk");
        List<String> out = new ArrayList<>();
        for (Object[] s : store.sources()) {
            VulnSource db = (VulnSource) s[1];
            String line = names.getOrDefault((String) s[0], (String) s[0]) + " (" + db.count() + " records";
            if (db.path() != null && new File(db.path()).exists()) {
                line += ", file dated " + new SimpleDateFormat("yyyy-MM-dd").format(new Date(new File(db.path()).lastModified()));
            }
            out.add(line + ")");
        }
        return out.isEmpty() ? "none loaded - severities are not shown" : String.join("; ", out);
    }
}
