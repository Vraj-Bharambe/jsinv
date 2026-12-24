package jsinv.engine;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Static detection: a port of jsinv_core.detect(), detect_path(),
 * detect_html_extras(), detect_sourcemap() and extract_redirects(), step for step
 * and in the same order. Every pattern comes from rules.json.
 */
public final class Detect {
    /** Ceiling on distinct versions per signature: more means a runaway pattern. */
    static final int MAX_SIG_VERSIONS = 12;
    private static final Pattern EDGE_JUNK = Pattern.compile("^[\\s\\-*/:]+|[\\s\\-*/:]+$");
    private static final Pattern WS = Pattern.compile("\\s+");
    private static final Pattern STARTS_ALPHA = Pattern.compile("^[A-Za-z]");
    private static final Pattern CDN_HOSTS = Pattern.compile("unpkg\\.com|jsdelivr\\.net|esm\\.sh|skypack|jspm");
    private static final Pattern GEN_VERSION = Pattern.compile("([0-9]+(?:\\.[0-9]+){0,3})");
    private static final Pattern GEN_PREFIX = Pattern.compile(
            "^\\s*(?:powered|built|made|generated|created)\\s+(?:by|with|using)\\s+", Pattern.CASE_INSENSITIVE);
    private static final Pattern GEN_STOP = Pattern.compile(
            "\\s+v?\\.?\\d|\\s+ver(?:sion)?\\b|\\s+[-|(–]|[;,|(]", Pattern.CASE_INSENSITIVE);
    private static final Pattern REDIRECT_SKIP = Pattern.compile("^(#|javascript:|data:|mailto:)", Pattern.CASE_INSENSITIVE);

    private Detect() {
    }

    private static String firstWord(String name) {
        String[] parts = WS.split(name.strip());
        return parts.length == 0 ? "" : parts[0].toLowerCase();
    }

    private static String trimEdges(String s) {
        return EDGE_JUNK.matcher(s).replaceAll("");
    }

    /**
     * All static detectors over one blob of text. Each detector is independent, so
     * they run in parallel and their results are joined in the Python order: the
     * output is identical to a serial run, findings and order alike.
     */
    public static List<Finding> detect(String text, String path, boolean presence) {
        List<Finding> out = new ArrayList<>();
        if (text == null || text.isEmpty()) return out;
        if (text.length() > Core.DEFAULT_SCAN_LIMIT) text = text.substring(0, Core.DEFAULT_SCAN_LIMIT);
        final String t = text;
        final String low = text.toLowerCase(java.util.Locale.ROOT);
        List<Supplier<List<Finding>>> units = new ArrayList<>();
        for (Rules.Rule r : Rules.SIGNATURES) if (low.contains(r.needs)) units.add(() -> unit(t, path, add -> signature(r, t, add)));
        for (int step = 2; step <= 7; step++) {
            final int k = step;
            units.add(() -> unit(t, path, add -> step(k, t, add)));
        }
        for (Rules.Rule r : Rules.MARKERS) units.add(() -> unit(t, path, add -> first(r, t, add, "marker", "medium")));
        if (presence) {
            for (Rules.Rule r : Rules.PRESENCE) units.add(() -> unit(t, path, add -> first(r, t, add, "presence", "low")));
        }
        // Small inputs are not worth the hand-off between threads.
        (t.length() < 200_000 ? units.stream() : units.parallelStream())
                .map(Supplier::get).forEachOrdered(out::addAll);
        return out;
    }

    private static List<Finding> unit(String t, String path, java.util.function.Consumer<Adder> body) {
        List<Finding> out = new ArrayList<>();
        body.accept((name, ver, pos, method, conf) -> {
            int[] lc = Core.lineCol(t, pos);
            out.add(new Finding(name, ver, path, lc[0], lc[1], Core.snippet(t, pos), method, conf));
        });
        return out;
    }

    /** 8 and 9: brand markers and presence rules report their first match only. */
    private static void first(Rules.Rule r, String t, Adder add, String method, String conf) {
        Matcher m = r.pattern.matcher(t);
        if (m.find()) add.add(r.name, "", m.start(), method, conf);
    }

    /** Version held in a minified variable: the nearest earlier ref = "x.y" (as jsinv_core.resolve_ref). */
    static String resolveRef(String t, String ref, int before, String number) {
        if (ref == null || ref.isEmpty()) return "";
        Matcher m = Pattern.compile("(?:^|[^\\w$.])" + Pattern.quote(ref) + "\\s*=\\s*[\"'`](" + number + ")[\"'`]")
                .matcher(t).region(0, before);
        String last = "";
        while (m.find()) last = m.group(1);
        return last;
    }

    /** 1. A library signature: every distinct version, not just the first match. */
    private static void signature(Rules.Rule r, String t, Adder add) {
        {
            Set<String> seen = new HashSet<>();
            Matcher m = r.pattern.matcher(t);
            boolean named = r.pattern.pattern().contains("(?<v>");
            boolean hasRef = r.pattern.pattern().contains("(?<ref>");
            // three.js releases are bare numbers
            String number = r.name.equals("three.js") ? "[0-9]{2,3}" : "[0-9]+\\.[0-9]+[\\w.\\-]*";
            while (m.find()) {
                String ver;
                if (named) {
                    ver = m.group("v") != null ? m.group("v")
                            : hasRef ? resolveRef(t, m.group("ref"), m.start(), number) : "";
                    if (ver.isEmpty()) continue;
                } else {
                    List<String> groups = new ArrayList<>();
                    for (int g = 1; g <= m.groupCount(); g++) {
                        String v = m.group(g);
                        if (v != null && !v.isEmpty()) groups.add(v);
                    }
                    ver = groups.size() > 1 ? String.join(".", groups) : (groups.isEmpty() ? "" : groups.get(0));
                }
                if (!seen.add(ver)) continue;
                add.add(r.name, ver, m.start(), "signature", ver.isEmpty() ? "medium" : "high");
                if (seen.size() >= MAX_SIG_VERSIONS) break;
            }
        }
    }

    /** Steps 2 to 7 of the core's detect(), one per call. */
    private static void step(int k, String t, Adder add) {
        switch (k) {
            case 2: pkgJson(t, add); break;
            case 3: registry(t, add); break;
            case 4: globalVersion(t, add); break;
            case 5: banner(t, add); break;
            case 6: bareBanner(t, add); break;
            default: npmAt(t, add);
        }
    }

    private static void pkgJson(String t, Adder add) {
        // 2. embedded package.json fragments, both key orders
        for (Matcher m = Core.m("RE_PKG_JSON", t); m.find(); ) add.add(m.group(1), m.group(2), m.start(), "package.json", "high");
        for (Matcher m = Core.m("RE_PKG_JSON_REV", t); m.find(); ) add.add(m.group(2), m.group(1), m.start(), "package.json", "high");
        for (String re : new String[]{"RE_PKG_PAIR", "RE_PKG_SHARE"}) {
            for (Matcher m = Core.m(re, t); m.find(); ) add.add(m.group(1), m.group(2), m.start(), "package.json", "high");
        }
    }

    private static void registry(String t, Adder add) {
        // 3. runtime version registries (Lit and anything using the same idiom)
        for (Matcher m = Core.m("RE_REGISTRY", t); m.find(); ) {
            add.add(Core.registryName(m.group(1)), m.group(2), m.start(), "global-registry", "high");
        }
    }

    private static void globalVersion(String t, Adder add) {
        // 4. version assigned onto a named global (Polymer.version, Quill.version, ...)
        for (Matcher m = Core.m("RE_GLOBAL_VERSION", t); m.find(); ) {
            String name = m.group(1);
            if (Rules.GENERIC_NAME_BLOCKLIST.contains(name.toLowerCase())) continue;
            if (name.equals(name.toUpperCase()) && name.length() > 12) continue;
            // Bootstrap 3 versions each of its parts (Affix.VERSION, Alert.VERSION); 'bs.affix' marks them
            if (t.contains("bs." + name.toLowerCase())) name = "Bootstrap";
            add.add(name, m.group(2), m.start(), "global-version", "high");
        }
    }

    private static void banner(String t, Adder add) {
        // 5. license banners, "Name v1.2.3"
        for (Matcher m = Core.m("RE_BANNER", t); m.find(); ) {
            String name = trimEdges(m.group(1));
            boolean generic = Rules.GENERIC_NAME_BLOCKLIST.contains(firstWord(name));
            if (name.equalsIgnoreCase("react")) {
                Matcher f = Core.m("RE_BANNER_FILE", t.substring(m.end(), Math.min(t.length(), m.end() + 80)));
                if (f.find()) name = f.group(1);
            }
            if (name.length() >= 2 && !generic
                    && STARTS_ALPHA.matcher(name).find()) {
                add.add(name, m.group(2), m.start(), "banner", "medium");
            }
        }
    }

    private static void bareBanner(String t, Adder add) {
        // 6. bare banners, "Slick 1.8.1" with no v prefix
        for (Matcher m = Core.m("RE_BANNER_BARE", t); m.find(); ) {
            String name = trimEdges(m.group(1));
            String ver = m.group(2);
            long major;
            try {
                major = Long.parseLong(ver.split("\\.")[0]);
            } catch (NumberFormatException e) {
                continue;
            }
            if (!Rules.GENERIC_NAME_BLOCKLIST.contains(firstWord(name)) && name.length() >= 2 && major <= 999) {
                add.add(name, ver, m.start(), "banner", "medium");
            }
        }
    }

    private static void npmAt(String t, Adder add) {
        // 7. pkg@version tokens (CDN paths, sourcemap paths, comments)
        for (Matcher m = Core.m("RE_NPM_AT", t); m.find(); ) {
            String name = m.group(1);
            String low = name.toLowerCase();
            if (Rules.GENERIC_NAME_BLOCKLIST.contains(low)) continue;
            if (low.startsWith("http") || low.startsWith("www")) continue;
            if (name.contains("@") && !name.startsWith("@")) continue;
            add.add(name, m.group(2), m.start(), "pkg@version", "medium");
        }
    }

    private interface Adder {
        void add(String name, String ver, int pos, String method, String conf);
    }

    /** Version hints from the URL or file name itself. */
    public static List<Finding> detectPath(String url) {
        List<Finding> out = new ArrayList<>();
        if (url == null || url.isEmpty()) return out;
        String ev = url.length() > 160 ? url.substring(0, 160) : url;
        Matcher m = Core.m("RE_CDNJS", url);
        if (m.find()) out.add(new Finding(m.group(1), m.group(2), url, 1, 1, ev, "cdn-path", "high"));
        else {
            m = Core.m("RE_DIR_VER", url);
            if (m.find()) out.add(new Finding(m.group(1), m.group(2), url, 1, 1, ev, "cdn-path", "medium"));
        }
        m = Core.m("RE_FILENAME_VER", url);
        if (m.find()) out.add(new Finding(m.group(1), m.group(2), url, 1, 1, ev, "filename", "medium"));
        m = Core.m("RE_QS_VER", url);
        if (m.find()) {
            String base = url.split("\\?", 2)[0];
            base = base.substring(base.lastIndexOf('/') + 1);
            if (base.isEmpty()) base = url;
            out.add(new Finding("asset:" + base, m.group(1), url, 1, 1, ev, "?ver=", "low"));
        }
        for (m = Core.m("RE_NODE_MODULES", url); m.find(); ) {
            out.add(new Finding(m.group(1).replace('\\', '/'), "", url, 1, 1, ev, "url:node_modules", "medium"));
        }
        if (CDN_HOSTS.matcher(url).find()) {
            for (m = Core.m("RE_NPM_AT", url); m.find(); ) {
                out.add(new Finding(m.group(1), m.group(2), url, 1, 1, ev, "cdn-pkg@ver", "high"));
            }
        }
        return out;
    }

    /** "Powered by Slider Revolution 5.4.8.1 - ..." gives "Slider Revolution". */
    static String generatorName(String content) {
        String rest = GEN_PREFIX.matcher(content == null ? "" : content).replaceFirst("").strip();
        String name = GEN_STOP.split(rest, 2)[0].strip();
        if (name.isEmpty() || name.length() > 40) {
            String[] w = WS.split(rest);
            name = w.length == 0 ? "" : w[0];
        }
        return name;
    }

    /** meta generator and ng-version, which only appear in HTML. */
    public static List<Finding> detectHtmlExtras(String body, String url) {
        List<Finding> out = new ArrayList<>();
        if (body == null || body.isEmpty()) return out;
        for (Matcher m = Core.m("RE_META_GEN", body); m.find(); ) {
            String val = m.group(1);
            Matcher mv = GEN_VERSION.matcher(val);
            int[] lc = Core.lineCol(body, m.start());
            out.add(new Finding(generatorName(val), mv.find() ? mv.group(1) : "", url, lc[0], lc[1],
                    val.length() > 120 ? val.substring(0, 120) : val, "meta-generator", "high"));
        }
        for (Matcher m = Core.m("RE_NG_VERSION", body); m.find(); ) {
            int[] lc = Core.lineCol(body, m.start());
            out.add(new Finding("Angular", m.group(1), url, lc[0], lc[1], "ng-version attribute", "html-attr", "high"));
        }
        return out;
    }

    /** Findings from a source map, plus [name, text] for each embedded source. */
    public static final class MapResult {
        public final List<Finding> findings = new ArrayList<>();
        public final List<String[]> sources = new ArrayList<>();
    }

    public static MapResult detectSourcemap(String body, String mapUrl) {
        MapResult r = new MapResult();
        Object parsed;
        try {
            parsed = Json.parse(body);
        } catch (RuntimeException e) {
            return r;
        }
        if (!(parsed instanceof Map)) return r;
        Map<String, Object> sm = Json.obj(parsed);
        List<Object> srcs = Json.arr(sm.get("sources"));
        List<Object> contents = Json.arr(sm.get("sourcesContent"));
        Map<String, String> pkgs = new LinkedHashMap<>();
        int max = 4000;
        for (int k = 0; k < Math.min(srcs.size(), max); k++) {
            String s = srcs.get(k) == null ? "null" : Json.str(srcs.get(k));
            for (Matcher m = Core.m("RE_NODE_MODULES", s); m.find(); ) {
                pkgs.putIfAbsent(m.group(1).replace('\\', '/'), s);
            }
            Matcher mv = Core.m("RE_NPM_AT", s);
            if (mv.find()) {
                r.findings.add(new Finding(mv.group(1), mv.group(2), mapUrl, 1, 1, cut(s, 160), "map:source-path", "high"));
            }
        }
        for (Map.Entry<String, String> e : pkgs.entrySet()) {
            r.findings.add(new Finding(e.getKey(), "", mapUrl, 1, 1, cut(e.getValue(), 160), "map:node_modules", "medium"));
        }
        for (int k = 0; k < Math.min(contents.size(), max); k++) {
            Object c = contents.get(k);
            if (c instanceof String && !((String) c).isEmpty()) {
                String name = k < srcs.size() && srcs.get(k) != null ? Json.str(srcs.get(k)) : mapUrl + "#" + k;
                r.sources.add(new String[]{name, (String) c});
            }
        }
        return r;
    }

    private static String cut(String s, int n) {
        return s.length() > n ? s.substring(0, n) : s;
    }

    /** Redirect targets declared inside a body (meta refresh, JS location). */
    public static Set<String> extractRedirects(String body) {
        Set<String> out = new LinkedHashSet<>();
        if (body == null || body.isEmpty()) return out;
        for (String name : new String[]{"RE_META_REFRESH", "RE_META_REFRESH_REV", "RE_JS_REDIRECT", "RE_JS_REDIRECT_CALL"}) {
            for (Matcher m = Core.m(name, body); m.find(); ) {
                String target = m.group(1) == null ? "" : m.group(1).strip();
                if (target.isEmpty() || target.equals("/") || REDIRECT_SKIP.matcher(target).find()) continue;
                out.add(target);
            }
        }
        return out;
    }

    public static String sourcemapUrl(String body) {
        Matcher m = Core.m("RE_SOURCEMAP", body == null ? "" : body);
        return m.find() && !m.group(1).startsWith("data:") ? m.group(1) : null;
    }
}
