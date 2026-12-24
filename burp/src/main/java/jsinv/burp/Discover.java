package jsinv.burp;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jsinv.engine.Core;
import jsinv.engine.Json;
import jsinv.engine.Rules;

/** Link and asset discovery for the active scan: ported from jsinv_burp.py. */
final class Discover {
    private static final int IS = Pattern.CASE_INSENSITIVE | Pattern.DOTALL;
    /** Quotes are optional in HTML, and minifiers drop them: &lt;script src=/app.js&gt;. */
    private static final String ATTR = "\\s*=\\s*(?:([\"'])(.*?)\\1|([^\\s\"'>]+))";
    static final Pattern SCRIPT_SRC = Pattern.compile("<script\\b[^>]*?\\bsrc" + ATTR, IS);
    static final Pattern LINK_HREF = Pattern.compile("<link\\b[^>]*?\\bhref" + ATTR, IS);
    static final Pattern A_HREF = Pattern.compile("<a\\b[^>]*?\\bhref" + ATTR, IS);
    static final Pattern ES_IMPORT = Pattern.compile("\\bimport\\s+(?:[\\w*{}$,\\s]+?\\s+from\\s+)?[\"']([^\"']{1,400})[\"']");
    static final Pattern DYN_IMPORT = Pattern.compile("\\bimport\\s*\\(\\s*[\"']([^\"']{1,400})[\"']\\s*\\)");
    static final Pattern REQUIRE = Pattern.compile("\\brequire\\s*\\(\\s*[\"']([^\"']{1,400})[\"']\\s*\\)");
    static final Pattern IMPORT_SCRIPTS = Pattern.compile("\\bimportScripts\\s*\\(\\s*[\"']([^\"']{1,400})[\"']");
    static final Pattern WORKER = Pattern.compile("\\bnew\\s+(?:Shared)?Worker\\s*\\(\\s*[\"']([^\"']{1,400})[\"']");
    static final Pattern STR_ASSET = Pattern.compile(
            "[\"'`]([^\"'`\\s<>()]{2,300}?\\.(?:m?js|cjs|css|json|wasm|map)(?:\\?[^\"'`\\s<>()]{0,120})?)[\"'`]",
            Pattern.CASE_INSENSITIVE);
    static final Pattern PUBLIC_PATH = Pattern.compile("\\.p\\s*=\\s*[\"']([^\"']{0,200})[\"']");
    static final Pattern MAP_LITERAL = Pattern.compile(
            "\\{((?:\\s*(?:\"[^\"\\n]{1,120}\"|'[^'\\n]{1,120}'|\\d{1,6})\\s*:\\s*"
                    + "(?:\"[^\"\\n]{1,120}\"|'[^'\\n]{1,120}')\\s*,){1,}\\s*"
                    + "(?:\"[^\"\\n]{1,120}\"|'[^'\\n]{1,120}'|\\d{1,6})\\s*:\\s*"
                    + "(?:\"[^\"\\n]{1,120}\"|'[^'\\n]{1,120}')\\s*)\\}");
    static final Pattern MAP_PAIR = Pattern.compile(
            "(?:\"([^\"\\n]{1,120})\"|'([^'\\n]{1,120})'|(\\d{1,6}))\\s*:\\s*(?:\"([^\"\\n]{1,120})\"|'([^'\\n]{1,120})')");
    static final Pattern NEXT_BUILDID = Pattern.compile("\"buildId\"\\s*:\\s*\"([\\w\\-]{1,60})\"");
    private static final Pattern ASSET_SUFFIX = Pattern.compile("\\.(?:m?js|css|json|map)(?:\\?|$)", Pattern.CASE_INSENSITIVE);
    private static final Pattern QUOTED_ASSET = Pattern.compile("[\"']([^\"']{2,300}?\\.(?:m?js|css|json|map)(?:\\?[^\"']{0,80})?)[\"']");
    private static final Pattern HASHISH = Pattern.compile("^[0-9a-f]{8,32}$");

    static final String[] MANIFEST_PATHS = {
        "/asset-manifest.json", "/build-manifest.json", "/manifest.json",
        "/static/asset-manifest.json", "/static/js/manifest.json", "/assets/manifest.json",
        "/precache-manifest.js", "/sw.js", "/service-worker.js", "/serviceworker.js",
        "/mix-manifest.json", "/rev-manifest.json", "/webpack-assets.json",
        "/.vite/manifest.json", "/dist/.vite/manifest.json", "/build/manifest.json",
    };

    private Discover() {
    }

    static Set<String> extractLinks(String body, boolean html) {
        Set<String> links = new LinkedHashSet<>();
        if (body == null || body.isEmpty()) return links;
        if (html) {
            for (Pattern p : new Pattern[]{SCRIPT_SRC, LINK_HREF, A_HREF}) {
                for (Matcher m = p.matcher(body); m.find(); ) links.add(m.group(2) != null ? m.group(2) : m.group(3));
            }
        }
        for (Pattern p : new Pattern[]{ES_IMPORT, DYN_IMPORT, REQUIRE, IMPORT_SCRIPTS, WORKER}) {
            for (Matcher m = p.matcher(body); m.find(); ) {
                String t = m.group(1);
                if (t.startsWith(".") || t.startsWith("/") || t.startsWith("http:") || t.startsWith("https:")
                        || t.startsWith("//") || t.endsWith(".js") || t.endsWith(".mjs") || t.endsWith(".css")) {
                    links.add(t);
                }
            }
        }
        for (Matcher m = STR_ASSET.matcher(body); m.find(); ) {
            if (!m.group(1).startsWith("data:")) links.add(m.group(1));
        }
        String map = jsinv.engine.Detect.sourcemapUrl(body);
        if (map != null) links.add(map);
        return links;
    }

    static boolean parsesAsJson(String body) {
        try {
            return Json.parse(body) != null;
        } catch (RuntimeException e) {
            return false;
        }
    }

    static Set<String> extractManifestAssets(String body) {
        Set<String> out = new LinkedHashSet<>();
        if (body == null || body.isEmpty()) return out;
        try {
            Deque<Object> stack = new ArrayDeque<>();
            Object root = Json.parse(body);
            if (root != null) stack.push(root);
            while (!stack.isEmpty()) {
                Object cur = stack.pop();
                if (cur instanceof Map) {
                    for (Object v : Json.obj(cur).values()) if (v != null) stack.push(v);
                } else if (cur instanceof List) {
                    for (Object v : Json.arr(cur)) if (v != null) stack.push(v);
                } else if (cur instanceof String && ASSET_SUFFIX.matcher((String) cur).find()) {
                    out.add((String) cur);
                }
            }
            if (root != null) return out; // JSON keys are names ("742.chunk.js"), not paths
        } catch (RuntimeException ignored) {
            // not JSON: the quoted-string pass below still finds assets
        }
        for (Matcher m = QUOTED_ASSET.matcher(body); m.find(); ) out.add(m.group(1));
        return out;
    }

    private static boolean hashish(String v) {
        return HASHISH.matcher(v).find();
    }

    static Set<String> guessWebpackChunks(String body, int limit) {
        Set<String> cands = new LinkedHashSet<>();
        if (body == null || (!body.contains("webpack") && !body.contains("__webpack_require__"))) return cands;
        Set<String> pubs = new LinkedHashSet<>();
        for (Matcher m = PUBLIC_PATH.matcher(body); m.find(); ) pubs.add(m.group(1));
        pubs.add("/");
        List<Map<String, String>> maps = new ArrayList<>();
        for (Matcher m = MAP_LITERAL.matcher(body); m.find(); ) {
            Map<String, String> pairs = new LinkedHashMap<>();
            for (Matcher pm = MAP_PAIR.matcher(m.group(1)); pm.find(); ) {
                String k = pm.group(1) != null ? pm.group(1) : pm.group(2) != null ? pm.group(2) : pm.group(3);
                String v = pm.group(4) != null ? pm.group(4) : pm.group(5);
                if (k != null && v != null) pairs.put(k, v);
            }
            if (pairs.size() >= 2 && pairs.size() <= 600) maps.add(pairs);
        }
        int n = 0;
        for (String pub : pubs) {
            if (n++ >= 4) break;
            for (Map<String, String> pairs : maps) {
                long hashes = pairs.values().stream().filter(Discover::hashish).count();
                boolean hashMap = hashes > pairs.size() * 0.6;
                for (Map.Entry<String, String> e : pairs.entrySet()) {
                    String k = e.getKey(), v = e.getValue();
                    if (hashMap) {
                        cands.add(pub + k + "." + v + ".js");
                        cands.add(pub + "static/js/" + k + "." + v + ".chunk.js");
                    } else if (v.toLowerCase().endsWith(".js") || v.toLowerCase().endsWith(".mjs")) {
                        cands.add(pub + v);
                    } else {
                        cands.add(pub + v + ".js");
                        cands.add(pub + "js/" + v + ".js");
                    }
                }
            }
            for (Map<String, String> a : maps) {
                for (Map<String, String> b : maps) {
                    if (a == b) continue;
                    Set<String> shared = new LinkedHashSet<>(a.keySet());
                    shared.retainAll(b.keySet());
                    if (shared.size() < 2) continue;
                    int k = 0;
                    for (String key : shared) {
                        if (k++ >= 200) break;
                        if (hashish(b.get(key)) && !hashish(a.get(key))) {
                            cands.add(pub + "static/js/" + a.get(key) + "." + b.get(key) + ".chunk.js");
                            cands.add(pub + a.get(key) + "." + b.get(key) + ".js");
                        }
                    }
                }
            }
        }
        Set<String> out = new LinkedHashSet<>();
        for (String c : cands) {
            if (out.size() >= limit) break;
            out.add(c);
        }
        return out;
    }

    static boolean unsafe(String url) {
        return Core.isUnsafeUrl(url);
    }

    static String coreVersion() {
        return Rules.CORE_VERSION;
    }
}
