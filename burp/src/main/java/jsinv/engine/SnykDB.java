package jsinv.engine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Snyk data the user generates (snyk test --json, an API response, or a
 * {package: [vulns]} map). Snyk's database is not redistributable. Port of core.SnykDB.
 */
public final class SnykDB implements VulnSource {
    private static final Pattern SPEC = Pattern.compile("^(<=|>=|<|>|=)?\\s*v?([0-9][\\w.\\-+]*)$");
    private final Map<String, List<Map<String, Object>>> byPackage = new HashMap<>();
    private int count;
    private String path;

    public SnykDB() {
    }

    public SnykDB(String path) throws IOException {
        this.path = path;
        ingest(Json.parse(new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8)));
    }

    public int ingest(Object data) {
        List<Object> records = new ArrayList<>();
        if (data instanceof Map) {
            Map<String, Object> d = Json.obj(data);
            if (d.get("vulnerabilities") instanceof List) {
                records = Json.arr(d.get("vulnerabilities"));
            } else if (d.get("issues") instanceof Map) {
                records = Json.arr(Json.obj(d.get("issues")).get("vulnerabilities"));
            } else {
                for (Map.Entry<String, Object> e : d.entrySet()) {
                    if (e.getValue() instanceof List) for (Object v : Json.arr(e.getValue())) add(e.getKey(), Json.obj(v));
                }
                return count;
            }
        } else if (data instanceof List) {
            records = Json.arr(data);
        }
        for (Object o : records) {
            Map<String, Object> v = Json.obj(o);
            String pkg = firstTruthy(v, "packageName", "package", "moduleName");
            if (!pkg.isEmpty()) add(pkg, v);
        }
        return count;
    }

    private static String firstTruthy(Map<String, Object> v, String... keys) {
        for (String k : keys) if (Json.truthy(v.get(k))) return Json.str(v.get(k));
        return "";
    }

    private void add(String pkg, Map<String, Object> v) {
        byPackage.computeIfAbsent(pkg.toLowerCase(), k -> new ArrayList<>()).add(v);
        count++;
    }

    static boolean versionAffected(Map<String, Object> v, String version) {
        Object rng = v.get("semver");
        Object specsObj = rng instanceof Map ? Json.obj(rng).get("vulnerable") : null;
        List<Object> specs;
        if (specsObj instanceof String) {
            specs = new ArrayList<>();
            specs.add(specsObj);
        } else {
            specs = Json.arr(specsObj);
        }
        if (specs.isEmpty()) {
            // Neither a range nor a fixed version: claiming "all versions" put a
            // false Critical in front of a client.
            for (Object f : Json.arr(v.get("fixedIn"))) if (Core.verLt(version, Json.str(f))) return true;
            return false;
        }
        for (Object specRaw : specs) {
            String spec = Json.str(specRaw).strip();
            boolean ok = true;
            for (String part : spec.split("\\s+", -1)) {
                Matcher m = SPEC.matcher(part);
                if (!m.find()) {
                    ok = false;
                    break;
                }
                String op = m.group(1) == null ? "=" : m.group(1), ref = m.group(2);
                int c = Core.compareVersions(version, ref);
                if (op.equals("<") && !(c < 0)) ok = false;
                else if (op.equals("<=") && c > 0) ok = false;
                else if (op.equals(">") && !(c > 0)) ok = false;
                else if (op.equals(">=") && !(c >= 0)) ok = false;
                else if (op.equals("=") && c != 0) ok = false;
                if (!ok) break;
            }
            if (ok) return true;
        }
        return false;
    }

    @Override
    public List<Map<String, Object>> vulnsFor(String component, String version) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (version == null || version.isEmpty()) return out;
        for (Map<String, Object> v : byPackage.getOrDefault(Core.npmName(component).toLowerCase(), List.of())) {
            if (!versionAffected(v, version)) continue;
            Map<String, Object> ident = Json.obj(v.get("identifiers"));
            List<String> cves = new ArrayList<>();
            for (Object c : Json.arr(ident.get("CVE"))) cves.add(Json.str(c));
            List<String> fixed = new ArrayList<>();
            for (Object f : Json.arr(v.get("fixedIn"))) fixed.add(Json.str(f));
            fixed.sort(Core::compareVersions);
            out.add(Core.makeVuln(v.get("severity"), String.join(", ", cves), firstTruthy(v, "title", "description"),
                    fixed.isEmpty() ? "" : fixed.get(0), "", Json.str(v.get("url")), "snyk", Json.str(v.get("id")),
                    v.get("cvssScore"), ""));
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
