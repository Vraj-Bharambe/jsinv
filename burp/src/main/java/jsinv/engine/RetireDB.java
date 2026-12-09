package jsinv.engine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** retire.js jsrepository JSON: extra signatures plus CVE mapping. Port of core.RetireDB. */
public final class RetireDB implements VulnSource {
    private static final String VER_TOKEN = "§§version§§";
    private final String path;
    final Map<String, Map<String, Object>> data = new LinkedHashMap<>();
    private final Map<String, String> index = new HashMap<>();
    private final List<Rules.Rule> filecontent = new ArrayList<>();
    private final List<Rules.Rule> filename = new ArrayList<>();
    private final List<Rules.Rule> uri = new ArrayList<>();

    public RetireDB(String path) throws IOException {
        this(Json.obj(Json.parse(new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8))), path);
    }

    public RetireDB(Map<String, Object> raw, String path) {
        this.path = path;
        for (Map.Entry<String, Object> e : raw.entrySet()) {
            String name = e.getKey();
            if (name.startsWith("-")) continue;
            Map<String, Object> entry = Json.obj(e.getValue());
            data.put(name, entry);
            for (String v : variants(name)) index.putIfAbsent(v, name);
            Map<String, Object> ex = Json.obj(entry.get("extractors"));
            add(ex.get("filecontent"), name, filecontent);
            add(ex.get("filename"), name, filename);
            add(ex.get("uri"), name, uri);
        }
    }

    private static void add(Object pats, String name, List<Rules.Rule> bucket) {
        for (Object p : Json.arr(pats)) {
            try {
                bucket.add(new Rules.Rule(name, Pattern.compile(
                        Json.str(p).replace(VER_TOKEN, "([0-9][0-9a-z_.\\-]+)"), Pattern.CASE_INSENSITIVE)));
            } catch (PatternSyntaxException ignored) {
                // retire.js ships a few patterns only JavaScript compiles; skip them
            }
        }
    }

    static Set<String> variants(String name) {
        String n = name.strip().toLowerCase();
        Set<String> out = new LinkedHashSet<>();
        out.add(n);
        // retire.js drops the dot in ".js": Prototype.js is "prototypejs" there.
        for (String c : new String[]{n.replace(".js", ""), n.replace(".js", "js"), n.replace(" ", "-"), n.replace(" ", ""),
                n.replace("-", ""), n.replace("_", "-")}) {
            if (!c.isEmpty()) out.add(c);
        }
        return out;
    }

    public String resolve(String name) {
        if (data.containsKey(name)) return name;
        for (String v : variants(name)) {
            String k = index.get(v);
            if (k != null) return k;
        }
        return null;
    }

    @Override
    public List<Map<String, Object>> vulnsFor(String component, String version) {
        List<Map<String, Object>> out = new ArrayList<>();
        String key = resolve(component);
        Map<String, Object> entry = key == null ? null : data.get(key);
        if (entry == null || version == null || version.isEmpty()) return out;
        for (Object o : Json.arr(entry.get("vulnerabilities"))) {
            Map<String, Object> v = Json.obj(o);
            String below = Json.str(v.get("below")), above = Json.str(v.get("atOrAbove"));
            if (!below.isEmpty() && !Core.verLt(version, below)) continue;
            if (!above.isEmpty() && !Core.verGe(version, above)) continue;
            Map<String, Object> ident = Json.obj(v.get("identifiers"));
            List<String> cves = new ArrayList<>();
            for (Object c : Json.arr(ident.get("CVE"))) cves.add(Json.str(c));
            String summary = Json.truthy(ident.get("summary")) ? Json.str(ident.get("summary")) : Json.str(ident.get("bug"));
            List<Object> info = Json.arr(v.get("info"));
            out.add(Core.makeVuln(v.get("severity"), String.join(", ", cves), summary, below, above,
                    info.isEmpty() ? "" : Json.str(info.get(0)), "retire", Json.str(ident.get("githubID")), null, ""));
        }
        return out;
    }

    /** retire.js content, file name and URI signatures, used as extra detection. */
    public List<Finding> scan(String url, String body) {
        List<Finding> out = new ArrayList<>();
        String u = url == null ? "" : url;
        if (body != null && !body.isEmpty()) {
            for (Rules.Rule r : filecontent) {
                Matcher m = r.pattern.matcher(body);
                if (m.find()) {
                    String ver = group1(m);
                    int[] lc = Core.lineCol(body, m.start());
                    out.add(new Finding(r.name, ver, u, lc[0], lc[1], Core.snippet(body, m.start()),
                            "retire:content", ver.isEmpty() ? "medium" : "high"));
                }
            }
        }
        String base = u.split("\\?", 2)[0];
        base = base.substring(base.lastIndexOf('/') + 1);
        for (Rules.Rule r : filename) {
            Matcher m = r.pattern.matcher(base);
            if (m.find()) {
                String ver = group1(m);
                out.add(new Finding(r.name, ver, u, 1, 1, base, "retire:filename", ver.isEmpty() ? "low" : "high"));
            }
        }
        for (Rules.Rule r : uri) {
            Matcher m = r.pattern.matcher(u);
            if (m.find()) {
                String ver = group1(m);
                out.add(new Finding(r.name, ver, u, 1, 1, u.length() > 160 ? u.substring(0, 160) : u,
                        "retire:uri", ver.isEmpty() ? "low" : "high"));
            }
        }
        return out;
    }

    private static String group1(Matcher m) {
        return m.groupCount() >= 1 && m.group(1) != null ? m.group(1) : "";
    }

    @Override
    public int count() {
        return data.size();
    }

    @Override
    public String path() {
        return path;
    }
}
