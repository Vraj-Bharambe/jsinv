package jsinv.engine;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The detection tables, loaded from rules.json - which gen_js_rules.py generates
 * from jsinv_core.py. Nothing here is typed by hand, so the Java engine cannot
 * drift from the Python one; the self-test proves it.
 */
public final class Rules {
    public static final class Rule {
        public final String name;
        public final Pattern pattern;
        /** Lower-case text every match contains; a file without it needs no regex run. "" when unknown. */
        final String needs;

        Rule(String name, Pattern pattern) {
            this(name, pattern, "");
        }

        Rule(String name, Pattern pattern, String needs) {
            this.name = name;
            this.pattern = pattern;
            this.needs = needs;
        }
    }

    public static final String CORE_VERSION;
    public static final List<Rule> SIGNATURES = new ArrayList<>();
    public static final List<Rule> MARKERS = new ArrayList<>();
    public static final List<Rule> PRESENCE = new ArrayList<>();
    public static final Map<String, Pattern> RE = new HashMap<>();
    public static final Set<String> GENERIC_NAME_BLOCKLIST = new HashSet<>();
    public static final Map<String, String> CANONICAL = new HashMap<>();
    public static final Map<String, String> REGISTRY_NAMES = new HashMap<>();
    public static final Map<String, String> NPM_NAMES = new HashMap<>();
    public static final Map<String, Integer> SEVERITY_RANK = new HashMap<>();
    public static final Map<String, String> SEVERITY_LABEL = new HashMap<>();
    public static final Map<String, String> SEVERITY_ALIASES = new HashMap<>();
    public static final List<Object> SELFTEST;
    public static final List<Object> REDIRECT_SELFTEST;
    public static final List<Object> SEVERITY_SELFTEST;

    static {
        Map<String, Object> d = Json.obj(Json.parse(resource("/jsinv/rules.json")));
        CORE_VERSION = Json.str(d.get("CORE_VERSION"));
        // Python compiles signatures with re.I; markers and presence are case-sensitive.
        rules(d.get("SIGNATURES"), SIGNATURES, Pattern.CASE_INSENSITIVE);
        rules(d.get("MARKERS"), MARKERS, 0);
        rules(d.get("PRESENCE"), PRESENCE, 0);
        for (Map.Entry<String, Object> e : Json.obj(d.get("RE")).entrySet()) {
            Map<String, Object> spec = Json.obj(e.getValue());
            RE.put(e.getKey(), compile(Json.str(spec.get("src")), Json.str(spec.get("flags"))));
        }
        for (Object o : Json.arr(d.get("GENERIC_NAME_BLOCKLIST"))) GENERIC_NAME_BLOCKLIST.add(Json.str(o));
        strings(d.get("CANONICAL"), CANONICAL);
        strings(d.get("REGISTRY_NAMES"), REGISTRY_NAMES);
        strings(d.get("NPM_NAMES"), NPM_NAMES);
        strings(d.get("SEVERITY_LABEL"), SEVERITY_LABEL);
        strings(d.get("SEVERITY_ALIASES"), SEVERITY_ALIASES);
        for (Map.Entry<String, Object> e : Json.obj(d.get("SEVERITY_RANK")).entrySet()) {
            SEVERITY_RANK.put(e.getKey(), ((Number) e.getValue()).intValue());
        }
        SELFTEST = Json.arr(d.get("SELFTEST"));
        REDIRECT_SELFTEST = Json.arr(d.get("REDIRECT_SELFTEST"));
        SEVERITY_SELFTEST = Json.arr(d.get("SEVERITY_SELFTEST"));
    }

    private Rules() {
    }

    public static Pattern re(String name) {
        Pattern p = RE.get(name);
        if (p == null) throw new IllegalStateException("rules.json has no " + name);
        return p;
    }

    public static Pattern compile(String src, String flags) {
        int f = 0;
        if (flags.contains("i")) f |= Pattern.CASE_INSENSITIVE;
        if (flags.contains("m")) f |= Pattern.MULTILINE;
        if (flags.contains("s")) f |= Pattern.DOTALL;
        return Pattern.compile(src, f);
    }

    private static void rules(Object list, List<Rule> out, int flags) {
        for (Object o : Json.arr(list)) {
            List<Object> pair = Json.arr(o);
            out.add(new Rule(Json.str(pair.get(0)), Pattern.compile(Json.str(pair.get(1)), flags),
                    pair.size() > 2 ? Json.str(pair.get(2)) : ""));
        }
    }

    private static void strings(Object map, Map<String, String> out) {
        for (Map.Entry<String, Object> e : Json.obj(map).entrySet()) out.put(e.getKey(), Json.str(e.getValue()));
    }

    static String resource(String path) {
        try (InputStream in = Rules.class.getResourceAsStream(path)) {
            if (in == null) throw new IllegalStateException(path + " is missing from the jar");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** For the Diagnostics log. */
    public static Map<String, Integer> counts() {
        Map<String, Integer> m = new LinkedHashMap<>();
        m.put("signatures", SIGNATURES.size());
        m.put("markers", MARKERS.size());
        m.put("presence", PRESENCE.size());
        return m;
    }
}
