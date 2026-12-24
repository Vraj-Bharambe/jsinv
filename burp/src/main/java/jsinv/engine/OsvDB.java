package jsinv.engine;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * OSV.dev data (aggregates the GitHub Advisory Database). Port of core.OsvDB.
 *
 * Records are cut to what matching needs as they load (compact()), then stored as
 * small objects with interned version strings: the npm archive holds over 230,000
 * records, and kept as maps they would cost Burp several hundred megabytes.
 */
public final class OsvDB implements VulnSource {
    private static final String[] KINDS = {"introduced", "fixed", "last_affected"};

    private static final class Range {
        String type;
        String[][] events;      // {"introduced" | "fixed" | "last_affected", version}, in order
    }

    private static final class Affected {
        Range[] ranges;
        String[] versions;      // null when the record has none
    }

    private static final class Record {
        String id, summary, dbSeverity, vector;
        String[] cves;
    }

    private final Map<String, List<Object[]>> byPackage = new HashMap<>();   // [Record, Affected]
    private final Map<String, String> pool = new HashMap<>();
    private int count;
    private String path;

    public OsvDB() {
    }

    public OsvDB(String path) throws IOException {
        load(path);
    }

    public int load(String p) throws IOException {
        path = p;
        File f = new File(p);
        if (f.isDirectory()) {
            try (Stream<Path> walk = Files.walk(f.toPath())) {
                for (Path q : (Iterable<Path>) walk::iterator) {
                    if (q.toString().toLowerCase().endsWith(".json")) loadFile(q.toString());
                }
            }
        } else if (p.toLowerCase().endsWith(".zip")) {
            try (ZipFile zf = new ZipFile(f)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    if (!e.getName().toLowerCase().endsWith(".json")) continue;
                    try (InputStream in = zf.getInputStream(e)) {
                        addRecord(Json.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
                    } catch (RuntimeException bad) {
                        // one unreadable advisory must not stop the other 230,000
                    }
                }
            }
        } else {
            loadFile(p);
        }
        pool.clear();
        return count;
    }

    private void loadFile(String p) {
        Object data;
        try {
            data = Json.parse(new String(Files.readAllBytes(Paths.get(p)), StandardCharsets.UTF_8));
        } catch (IOException | RuntimeException e) {
            return;
        }
        addAll(data);
    }

    /** Records from JSON text: the snapshot bundled in the jar. */
    public int loadText(String text, String label) {
        path = label;
        addAll(Json.parse(text));
        pool.clear();
        return count;
    }

    private void addAll(Object data) {
        if (data instanceof Map && Json.obj(data).containsKey("vulns")) data = Json.obj(data).get("vulns");
        if (data instanceof List) {
            for (Object rec : Json.arr(data)) addRecord(rec);
        } else {
            addRecord(data);
        }
    }

    private String intern(String s) {
        if (s == null) return null;
        String k = pool.putIfAbsent(s, s);
        return k == null ? s : k;
    }

    /** Only the fields matching and reporting use: core.OsvDB.compact(), field for field. */
    public static Map<String, Object> compact(Object raw) {
        if (!(raw instanceof Map)) return null;
        Map<String, Object> rec = Json.obj(raw);
        if (!Json.truthy(rec.get("id"))) return null;
        // MAL- records are malicious packages squatting a name; a page global called "esri"
        // is not one of them. A withdrawn advisory is a retraction or a duplicate.
        if (Json.str(rec.get("id")).startsWith("MAL-") || Json.truthy(rec.get("withdrawn"))) return null;
        List<Object> affected = new ArrayList<>();
        for (Object a : Json.arr(rec.get("affected"))) {
            Map<String, Object> aff = Json.obj(a);
            Map<String, Object> pkg = Json.obj(aff.get("package"));
            String eco = Json.str(pkg.get("ecosystem")).toLowerCase();
            if (!Json.truthy(pkg.get("name")) || (!eco.isEmpty() && !eco.equals("npm"))) continue;
            List<Object> ranges = new ArrayList<>();
            for (Object r : Json.arr(aff.get("ranges"))) {
                Map<String, Object> rng = Json.obj(r);
                List<Object> events = new ArrayList<>();
                for (Object ev : Json.arr(rng.get("events"))) {
                    Map<String, Object> e = Json.obj(ev);
                    if (e.containsKey("introduced") || e.containsKey("fixed") || e.containsKey("last_affected")) events.add(ev);
                }
                if (!events.isEmpty()) {
                    Map<String, Object> keep = new LinkedHashMap<>();
                    keep.put("type", rng.get("type"));
                    keep.put("events", events);
                    ranges.add(keep);
                }
            }
            Map<String, Object> entry = new LinkedHashMap<>();
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("name", pkg.get("name"));
            p.put("ecosystem", "npm");
            entry.put("package", p);
            if (!ranges.isEmpty()) entry.put("ranges", ranges);
            Object versions = aff.get("versions");
            // Keep the list whenever there is no range to match on, however long.
            if (versions instanceof List && (ranges.isEmpty() || Json.arr(versions).size() <= 400)) {
                entry.put("versions", versions);
            }
            affected.add(entry);
        }
        if (affected.isEmpty()) return null;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", rec.get("id"));
        List<Object> aliases = new ArrayList<>();
        for (Object a : Json.arr(rec.get("aliases"))) if (Json.str(a).startsWith("CVE-")) aliases.add(a);
        out.put("aliases", aliases);
        String summary = Json.truthy(rec.get("summary")) ? Json.str(rec.get("summary")) : Json.str(rec.get("details"));
        out.put("summary", summary.length() > 240 ? summary.substring(0, 240) : summary);
        out.put("affected", affected);
        Map<String, Object> dbs = Json.obj(rec.get("database_specific"));
        if (Json.truthy(dbs.get("severity"))) {
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("severity", dbs.get("severity"));
            out.put("database_specific", d);
        }
        for (Object s : Json.arr(rec.get("severity"))) {
            Map<String, Object> sv = Json.obj(s);
            if (Json.str(sv.get("type")).toUpperCase().startsWith("CVSS")) {
                Map<String, Object> keep = new LinkedHashMap<>();
                keep.put("type", sv.get("type"));
                keep.put("score", sv.get("score"));
                List<Object> one = new ArrayList<>();
                one.add(keep);
                out.put("severity", one);
                break;
            }
        }
        return out;
    }

    public void addRecord(Object raw) {
        Map<String, Object> rec = compact(raw);
        if (rec == null) return;
        Record r = new Record();
        r.id = Json.str(rec.get("id"));
        List<Object> aliases = Json.arr(rec.get("aliases"));
        r.cves = new String[aliases.size()];
        for (int k = 0; k < r.cves.length; k++) r.cves[k] = intern(Json.str(aliases.get(k)));
        r.summary = Json.str(rec.get("summary"));
        Object dbs = Json.obj(rec.get("database_specific")).get("severity");
        r.dbSeverity = dbs == null ? null : Json.str(dbs);
        List<Object> sev = Json.arr(rec.get("severity"));
        r.vector = sev.isEmpty() ? "" : Json.str(Json.obj(sev.get(0)).get("score"));
        for (Object a : Json.arr(rec.get("affected"))) {
            Map<String, Object> aff = Json.obj(a);
            String name = Json.str(Json.obj(aff.get("package")).get("name"));
            Affected x = new Affected();
            List<Object> ranges = Json.arr(aff.get("ranges"));
            x.ranges = new Range[ranges.size()];
            for (int k = 0; k < x.ranges.length; k++) {
                Map<String, Object> rng = Json.obj(ranges.get(k));
                Range g = new Range();
                g.type = Json.str(rng.get("type")).toUpperCase();
                List<String[]> events = new ArrayList<>();
                for (Object ev : Json.arr(rng.get("events"))) {
                    Map<String, Object> e = Json.obj(ev);
                    for (String kind : KINDS) {
                        if (e.containsKey(kind)) events.add(new String[]{kind, intern(Json.str(e.get(kind)))});
                    }
                }
                g.events = events.toArray(new String[0][]);
                x.ranges[k] = g;
            }
            if (aff.get("versions") instanceof List) {
                List<Object> vs = Json.arr(aff.get("versions"));
                x.versions = new String[vs.size()];
                for (int k = 0; k < x.versions.length; k++) x.versions[k] = intern(Json.str(vs.get(k)));
            }
            byPackage.computeIfAbsent(intern(name.toLowerCase()), k -> new ArrayList<>()).add(new Object[]{r, x});
            count++;
        }
    }

    private static boolean contains(String[] arr, String v) {
        if (arr == null) return false;
        for (String s : arr) if (v.equals(s)) return true;
        return false;
    }

    /** True if version falls inside this affected range: core.OsvDB._affects. */
    private static boolean affects(Affected aff, String version) {
        if (aff.versions != null && aff.versions.length > 0 && contains(aff.versions, version)) return true;
        if (aff.ranges.length == 0) return aff.versions != null && aff.versions.length > 0 && contains(aff.versions, version);
        for (Range r : aff.ranges) {
            if (!r.type.isEmpty() && !r.type.equals("SEMVER") && !r.type.equals("ECOSYSTEM")) continue;
            // one range can open and close more than once; the npm export lists events in version order
            boolean hit = true;
            for (String[] e : r.events) if (e[0].equals("introduced")) hit = false;
            for (String[] e : r.events) {
                int c = Core.compareVersions(version, e[1]);
                if (e[0].equals("introduced")) hit |= e[1].equals("0") || c >= 0;
                else if (e[0].equals("fixed") ? c >= 0 : c > 0) hit = false;
            }
            if (hit) return true;
        }
        return false;
    }

    /** The first fix above this version: 4.1.0 needs 4.3.1, not the 3.x branch's 3.4.1. */
    private static String fixedVersion(Affected aff, String version) {
        for (Range r : aff.ranges) {
            for (String[] e : r.events) if (e[0].equals("fixed") && Core.verLt(version, e[1])) return e[1];
        }
        return "";
    }

    @Override
    public List<Map<String, Object>> vulnsFor(String component, String version) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (version == null || version.isEmpty()) return out;
        List<Object[]> entries = byPackage.get(Core.npmName(component).toLowerCase());
        if (entries == null) return out;
        Set<String> seen = new HashSet<>();
        for (Object[] e : entries) {
            Record r = (Record) e[0];
            Affected a = (Affected) e[1];
            if (seen.contains(r.id) || !affects(a, version)) continue;
            seen.add(r.id);
            Double score = r.vector.isEmpty() ? null : Core.cvssBaseScore(r.vector);
            String sev = Core.normalizeSeverity(r.dbSeverity, score, r.vector);
            out.add(Core.makeVuln(sev, String.join(", ", r.cves), r.summary,
                    fixedVersion(a, version), "", "", "osv", r.id, score, r.vector));
        }
        return out;
    }

    @Override
    public int count() {
        return count;
    }

    @Override
    public String path() {
        return path;
    }
}
