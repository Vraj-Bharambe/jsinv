package jsinv.engine;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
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
    private final Map<String, String> npm = new HashMap<>();
    private final List<Rules.Rule> filecontent = new ArrayList<>();
    private final List<Rules.Rule> filename = new ArrayList<>();
    private final List<Rules.Rule> uri = new ArrayList<>();
    private final List<Object[]> replace = new ArrayList<>(); // {name, Pattern, "$1.$2"}
    private final Map<String, String[]> hashes = new HashMap<>();
    private static final Pattern REPLACE_SPEC = Pattern.compile("^/(.*[^\\\\])/([^/]+)/$", Pattern.DOTALL);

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
            String npmName = Json.str(entry.get("npmname"));
            if (!npmName.isEmpty() && !raw.containsKey(npmName)) npm.putIfAbsent(npmName, name);
            Map<String, Object> ex = Json.obj(entry.get("extractors"));
            // File content is matched with case, as retire.js does: its patterns rely on it.
            add(ex.get("filecontent"), name, filecontent, 0);
            List<Object> whole = new ArrayList<>();
            for (Object p : Json.arr(ex.get("filename"))) whole.add("^(?:" + Json.str(p) + ")$");
            add(whole, name, filename, Pattern.CASE_INSENSITIVE);
            add(ex.get("uri"), name, uri, Pattern.CASE_INSENSITIVE);
            // filecontentreplace: "/regex/$1.$2/" builds the version from several groups.
            for (Object spec : Json.arr(ex.get("filecontentreplace"))) {
                Matcher m = REPLACE_SPEC.matcher(Json.str(spec));
                if (!m.matches()) continue;
                List<Rules.Rule> one = new ArrayList<>();
                add(List.of(m.group(1)), name, one, 0);
                if (!one.isEmpty()) replace.add(new Object[]{name, one.get(0).pattern, m.group(2)});
            }
            for (Map.Entry<String, Object> h : Json.obj(ex.get("hashes")).entrySet())
                hashes.put(h.getKey().toLowerCase(), new String[]{name, Json.str(h.getValue())});
        }
    }

    // "(?:.|\r|\n)" means any character. Java's engine recurses once per character
    // on a repeated alternation and overflows the stack on a large file; [\s\S] is
    // the same set and loops instead. (easyXDM's retire.js patterns use it.)
    private static final Pattern ANY_CHAR_ALT =
            Pattern.compile("\\((?:\\?:)?(?:\\.|\r|\n|\\\\r|\\\\n)(?:\\|(?:\\.|\r|\n|\\\\r|\\\\n))+\\)");

    static String javaSafe(String src) {
        Matcher m = ANY_CHAR_ALT.matcher(src);
        StringBuilder out = new StringBuilder();
        while (m.find()) m.appendReplacement(out, Matcher.quoteReplacement(m.group().contains(".") ? "[\\s\\S]" : m.group()));
        return m.appendTail(out).toString();
    }

    private static void add(Object pats, String name, List<Rules.Rule> bucket, int flags) {
        for (Object p : Json.arr(pats)) {
            try {
                bucket.add(new Rules.Rule(name, Pattern.compile(
                        javaSafe(Json.str(p).replace(VER_TOKEN, "([0-9][0-9a-z_.\\-]+)")), flags)));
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
        return npm.get(Core.npmName(name));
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
            if (Json.arr(v.get("excludes")).contains(version)) continue;
            Map<String, Object> ident = Json.obj(v.get("identifiers"));
            List<String> cves = new ArrayList<>();
            for (Object c : Json.arr(ident.get("CVE"))) cves.add(Json.str(c));
            String summary = Json.truthy(ident.get("summary")) ? Json.str(ident.get("summary")) : Json.str(ident.get("bug"));
            List<Object> info = Json.arr(v.get("info"));
            out.add(Core.makeVuln(v.get("severity"), String.join(", ", cves), summary, below, above,
                    info.isEmpty() ? "" : Json.str(info.get(0)), "retire", !Json.str(ident.get("githubID")).isEmpty() ? Json.str(ident.get("githubID"))
                            : !Json.str(ident.get("retid")).isEmpty() ? "retire.js #" + Json.str(ident.get("retid"))
                            : !Json.str(ident.get("issue")).isEmpty() ? "issue #" + Json.str(ident.get("issue")) : "", null, ""));
        }
        return out;
    }

    /** One pathological pattern skips this file; it must not end the whole scan. */
    private static boolean find(Matcher m) {
        try {
            return m.find();
        } catch (StackOverflowError e) {
            return false;
        }
    }

    static String sha1(String body) {
        try {
            byte[] d = java.security.MessageDigest.getInstance("SHA-1").digest(body.getBytes(StandardCharsets.UTF_8));
            StringBuilder s = new StringBuilder();
            for (byte b : d) s.append(String.format("%02x", b));
            return s.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            return "";
        }
    }

    /** retire.js content, file name and URI signatures, used as extra detection. */
    public List<Finding> scan(String url, String body) {
        List<Finding> out = new ArrayList<>();
        String u = url == null ? "" : url;
        if (body != null && !body.isEmpty()) {
            if (!hashes.isEmpty()) {                     // of the file as served: before the LF change below
                String sha1 = sha1(body);
                String[] hit = hashes.get(sha1);
                if (hit != null) out.add(new Finding(hit[0], hit[1], u, 1, 1, "sha1=" + sha1, "retire:hash", "high"));
            }
            body = body.replace("\r\n", "\n");          // retire.js patterns expect LF
            List<Object[]> rules = new ArrayList<>();
            for (Rules.Rule r : filecontent) rules.add(new Object[]{r.name, r.pattern, "$1"});
            rules.addAll(replace);
            for (Object[] r : rules) {
                Set<String> seen = new HashSet<>();
                // every copy in the file, not only the first: the second may be the old one
                for (Matcher m = ((Pattern) r[1]).matcher(body); find(m); ) {
                    String ver = version(m, (String) r[2]);
                    if (!seen.add(ver)) continue;
                    int[] lc = Core.lineCol(body, m.start());
                    out.add(new Finding((String) r[0], ver, u, lc[0], lc[1], Core.snippet(body, m.start()),
                            "retire:content", ver.isEmpty() ? "medium" : "high"));
                    if (seen.size() >= Detect.MAX_SIG_VERSIONS) break;
                }
            }
        }
        String base = u.split("\\?", 2)[0];
        base = base.substring(base.lastIndexOf('/') + 1);
        for (Rules.Rule r : filename) {
            Matcher m = r.pattern.matcher(base);
            if (m.find() && !hashish(m)) {
                String ver = group1(m);
                out.add(new Finding(r.name, ver, u, 1, 1, base, "retire:filename", ver.isEmpty() ? "low" : "high"));
            }
        }
        for (Rules.Rule r : uri) {
            Matcher m = r.pattern.matcher(u);
            if (m.find() && !hashish(m)) {
                String ver = group1(m);
                out.add(new Finding(r.name, ver, u, 1, 1, u.length() > 160 ? u.substring(0, 160) : u,
                        "retire:uri", ver.isEmpty() ? "low" : "high"));
            }
        }
        return out;
    }

    /** jquery-3f4a5b6c.js carries a build hash, not a version (retire.js has the same guard). */
    private static boolean hashish(Matcher m) {
        return Core.m("RE_HASHISH", group1(m)).find();
    }

    /** "$1.$2" filled in from the match. */
    private static String version(Matcher m, String template) {
        Matcher d = Pattern.compile("\\$(\\d)").matcher(template);
        StringBuilder ver = new StringBuilder();
        while (d.find()) {
            int g = Integer.parseInt(d.group(1));
            d.appendReplacement(ver, Matcher.quoteReplacement(g <= m.groupCount() && m.group(g) != null ? m.group(g) : ""));
        }
        return d.appendTail(ver).toString();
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
