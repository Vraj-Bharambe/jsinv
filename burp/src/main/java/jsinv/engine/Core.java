package jsinv.engine;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Helpers shared by detection, the databases and the reports. Each one is a port
 * of the function of the same name in jsinv_core.py; Python is the reference.
 */
public final class Core {
    public static final int DEFAULT_SCAN_LIMIT = 4_000_000;
    public static final Map<String, Integer> CONFIDENCE_ORDER = Map.of("high", 0, "medium", 1, "low", 2);

    private static final Pattern VER_SPLIT = Pattern.compile("[.\\-_]");
    private static final Pattern NUMERIC_BASE = Pattern.compile("[\\d.]*\\d[\\d.]*");
    private static final Pattern SPACES = Pattern.compile("\\s{2,}");
    private static final Pattern NPM_ID = Pattern.compile("^[a-z0-9][\\w.\\-]*$");
    private static final Pattern SCHEME_HOST = Pattern.compile("^[a-z][a-z0-9+.-]*://[^/?#]*", Pattern.CASE_INSENSITIVE);
    private static final Pattern FLOAT = Pattern.compile("[+-]?(\\d+(\\.\\d*)?|\\.\\d+)([eE][+-]?\\d+)?");

    private Core() {
    }

    // ------------------------------------------------------------------ names
    public static String canon(String name) {
        String n = name == null ? "" : name.strip();
        String low = n.toLowerCase();
        for (String key : new String[]{low, low.replace(".js", "").strip(),
                low.replace(".js", "").replace("-", " ").strip()}) {
            String c = Rules.CANONICAL.get(key);
            if (c != null) return c;
        }
        return n;
    }

    private static final Pattern NG1 = Pattern.compile("^[01]\\.");
    private static final Pattern THREE_REVISION = Pattern.compile("^([0-9]{2,3})(?:dev)?$");
    private static final Pattern REACT_NEXT = Pattern.compile("-next-[0-9a-f]+-[0-9]+$");

    /** {name, version} for the libraries whose name or number needs both: core.settle(). */
    static String[] settle(String component, String version) {
        String name = canon(component);
        if (name.equals("Angular") && (NG1.matcher(version).find()
                || (version.isEmpty() && component != null && component.strip().equals("angular")))) {
            name = "AngularJS";
        }
        Matcher three = THREE_REVISION.matcher(version);
        if (name.equals("three.js") && three.find()) version = "0." + three.group(1) + ".0";
        if (name.equals("React DOM")) version = REACT_NEXT.matcher(version).replaceFirst("");
        return new String[]{name, version};
    }

    public static String registryName(String raw) {
        String known = Rules.REGISTRY_NAMES.get(raw);
        if (known != null) return known;
        return raw.replaceAll("(?!^)(?=[A-Z])", "-").toLowerCase();
    }

    public static String npmName(String component) {
        String c = component == null ? "" : component.strip();
        String low = c.toLowerCase();
        String known = Rules.NPM_NAMES.get(low);
        if (known != null) return known;
        if (c.startsWith("@")) return c;
        if (NPM_ID.matcher(c).find()) return c;
        return low.replace(" ", "-").replace(".js", "");
    }

    // ------------------------------------------------------------------ versions
    private static String strip(String s, String chars) {
        int a = 0, b = s.length();
        while (a < b && chars.indexOf(s.charAt(a)) >= 0) a++;
        while (b > a && chars.indexOf(s.charAt(b - 1)) >= 0) b--;
        return s.substring(a, b);
    }

    public static String cleanVersion(String v) {
        String out = strip(v == null ? "" : v.strip(), ".-_ ");
        String prev = null;
        Pattern junk = Rules.re("VER_SUFFIX_JUNK");
        while (!out.equals(prev)) {
            prev = out;
            out = strip(junk.matcher(out).replaceAll(""), ".-_");
        }
        return out;
    }

    private static boolean allDigits(String p) {
        if (p.isEmpty()) return false;
        for (int k = 0; k < p.length(); k++) if (!Character.isDigit(p.charAt(k))) return false;
        return true;
    }

    private static final Object[] VER_PAD = {0, BigInteger.ZERO, ""};

    /**
     * core.ver_cmp(): part by part, a missing part counts as zero, so 2.0 == 2.0.0,
     * and text sorts below zero, so a pre-release comes before its release.
     */
    public static int compareVersions(String a, String b) {
        List<Object[]> ka = verKey(a), kb = verKey(b);
        for (int k = 0; k < Math.max(ka.size(), kb.size()); k++) {
            Object[] x = k < ka.size() ? ka.get(k) : VER_PAD, y = k < kb.size() ? kb.get(k) : VER_PAD;
            int c = Integer.compare((Integer) x[0], (Integer) y[0]);
            if (c == 0) c = ((BigInteger) x[1]).compareTo((BigInteger) y[1]);
            if (c == 0) c = ((String) x[2]).compareTo((String) y[2]);
            if (c != 0) return c < 0 ? -1 : 1;
        }
        return 0;
    }

    static List<Object[]> verKey(String v) {
        List<Object[]> out = new ArrayList<>();
        v = (v == null ? "" : v).split("\\+", 2)[0];   // "+..." is build metadata, not order: 1.8.3+sha.5 == 1.8.3
        String base = v.substring(0, Math.max(v.indexOf('-'), 0));
        int preAt = -1;
        if (NUMERIC_BASE.matcher(base).matches()) {
            preAt = 0;
            for (String p : base.split("\\.")) if (!p.isEmpty()) preAt++;
        }
        for (String p : VER_SPLIT.split(v, -1)) {
            // a number right after the first dash is a pre-release too: 1.8.3-1 < 1.8.3
            if (allDigits(p)) out.add(new Object[]{out.size() == preAt ? -2 : 0, new BigInteger(p), ""});
            else if (!p.isEmpty()) out.add(new Object[]{-1, BigInteger.ZERO, p.toLowerCase()});   // 3.0.0-rc1 < 3.0.0
        }
        return out;
    }

    public static boolean verLt(String a, String b) {
        return compareVersions(a, b) < 0;
    }

    public static boolean verGe(String a, String b) {
        return compareVersions(a, b) >= 0;
    }

    // ------------------------------------------------------------------ text positions
    public static int[] lineCol(String text, int pos) {
        int line = 1;
        for (int k = 0; k < pos; k++) if (text.charAt(k) == '\n') line++;
        int nl = pos == 0 ? -1 : text.lastIndexOf('\n', pos - 1);
        return new int[]{line, pos - nl};
    }

    public static String snippet(String text, int pos) {
        String s = text.substring(Math.max(0, pos - 30), Math.min(text.length(), pos + 110))
                .replace('\n', ' ').replace('\r', ' ');
        s = SPACES.matcher(s).replaceAll(" ").strip();
        return s.length() > 180 ? s.substring(0, 180) : s;
    }

    // ------------------------------------------------------------------ severity
    public static String severityFromCvss(Object score) {
        double s;
        if (score instanceof Number) s = ((Number) score).doubleValue();
        else if (score instanceof String && FLOAT.matcher(((String) score).strip()).matches()) {
            s = Double.parseDouble(((String) score).strip());
        } else return "";
        if (s >= 9.0) return "critical";
        if (s >= 7.0) return "high";
        if (s >= 4.0) return "medium";
        if (s > 0) return "low";
        return "info";
    }

    private static final Map<String, Map<String, Double>> CVSS_W = Map.of(
            "AV", Map.of("N", 0.85, "A", 0.62, "L", 0.55, "P", 0.2),
            "AC", Map.of("L", 0.77, "H", 0.44),
            "UI", Map.of("N", 0.85, "R", 0.62),
            "C", Map.of("H", 0.56, "L", 0.22, "N", 0.0),
            "I", Map.of("H", 0.56, "L", 0.22, "N", 0.0),
            "A", Map.of("H", 0.56, "L", 0.22, "N", 0.0));
    private static final Map<String, Map<String, Double>> CVSS_PR = Map.of(
            "U", Map.of("N", 0.85, "L", 0.62, "H", 0.27),
            "C", Map.of("N", 0.85, "L", 0.68, "H", 0.50));

    /** The spec's Roundup; Math.rint is Python's round() (half to even). */
    private static double cvssRoundup(double value) {
        long i = (long) Math.rint(value * 100000);
        if (i % 10000 == 0) return i / 100000.0;
        return (Math.floor(i / 10000.0) + 1) / 10.0;
    }

    /** CVSS v3.x base score from a vector string, or null if unparseable. */
    public static Double cvssBaseScore(Object vector) {
        if (!Json.truthy(vector)) return null;
        Map<String, String> parts = new LinkedHashMap<>();
        for (String item : String.valueOf(vector).split("/", -1)) {
            int at = item.indexOf(':');
            if (at >= 0) parts.put(item.substring(0, at).strip().toUpperCase(), item.substring(at + 1).strip().toUpperCase());
        }
        if (!parts.containsKey("AV")) return null;
        String scope = parts.getOrDefault("S", "U");
        Double av = get(CVSS_W, "AV", parts.get("AV")), ac = get(CVSS_W, "AC", parts.get("AC"));
        Double pr = get(CVSS_PR, scope, parts.get("PR")), ui = get(CVSS_W, "UI", parts.get("UI"));
        Double c = get(CVSS_W, "C", parts.get("C")), i = get(CVSS_W, "I", parts.get("I"));
        Double a = get(CVSS_W, "A", parts.get("A"));
        if (av == null || ac == null || pr == null || ui == null || c == null || i == null || a == null) return null;
        double iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
        double impact = "C".equals(scope) ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
        if (impact <= 0) return 0.0;
        double exploitability = 8.22 * av * ac * pr * ui;
        double raw = (impact + exploitability) * ("C".equals(scope) ? 1.08 : 1.0);
        return cvssRoundup(Math.min(raw, 10.0));
    }

    private static Double get(Map<String, Map<String, Double>> table, String k1, String k2) {
        Map<String, Double> m = table.get(k1);
        return m == null || k2 == null ? null : m.get(k2);
    }

    /** One of critical, high, medium, low, info, or "" (unknown). */
    public static String normalizeSeverity(Object value, Object cvssScore, Object cvssVector) {
        String v = (value == null ? "" : String.valueOf(value)).strip().toLowerCase();
        String alias = Rules.SEVERITY_ALIASES.get(v);
        if (alias != null) return alias;
        if (cvssScore != null) {
            String s = severityFromCvss(cvssScore);
            if (!s.isEmpty()) return s;
        }
        if (FLOAT.matcher(v).matches()) return severityFromCvss(v);
        for (Object vec : new Object[]{cvssVector, value}) {
            String s = severityFromCvss(cvssBaseScore(vec));
            if (!s.isEmpty()) return s;
        }
        return "";
    }

    public static String normalizeSeverity(Object value) {
        return normalizeSeverity(value, null, null);
    }

    public static int severityRank(Object value) {
        return Rules.SEVERITY_RANK.getOrDefault(normalizeSeverity(value), 5);
    }

    public static String severityLabel(Object value) {
        return Rules.SEVERITY_LABEL.getOrDefault(normalizeSeverity(value), "-");
    }

    public static String maxSeverity(Collection<Map<String, Object>> vulns) {
        String best = "";
        if (vulns == null) return best;
        for (Map<String, Object> v : vulns) {
            if (severityRank(v.get("severity")) < severityRank(best)) best = normalizeSeverity(v.get("severity"));
        }
        return best;
    }

    public static Map<String, Object> makeVuln(Object severity, String cve, String summary, String below,
                                               String atOrAbove, String info, String source, String id,
                                               Object cvssScore, String cvssVector) {
        String sev = normalizeSeverity(severity, cvssScore, cvssVector);
        String sum = summary == null ? "" : summary;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("severity", sev);
        m.put("severity_label", severityLabel(sev));
        m.put("cve", cve == null ? "" : cve);
        m.put("summary", sum.length() > 300 ? sum.substring(0, 300) : sum);
        // retire.js and OSV write 999-style versions (2.999.999, 999.999.999) for "no fixed release".
        m.put("below", below == null || below.matches("(?:.*\\.)?9{3,}(?:\\..*)?") ? "" : below);
        m.put("atOrAbove", atOrAbove == null ? "" : atOrAbove);
        m.put("info", info == null ? "" : info);
        m.put("source", source == null ? "" : source);
        m.put("id", id == null ? "" : id);
        m.put("cvss_score", cvssScore);
        m.put("cvss_vector", cvssVector == null ? "" : cvssVector);
        return m;
    }

    // ------------------------------------------------------------------ links
    /** A page or endpoint that reads like logout or a destructive action. */
    public static boolean isUnsafeUrl(String url) {
        if (url == null) return false;
        String rest = SCHEME_HOST.matcher(url).replaceFirst("");
        String path = rest.split("[?#]", 2)[0];
        if (Rules.re("RE_STATIC_ASSET").matcher(path).find()) return false;
        return Rules.re("RE_UNSAFE_URL").matcher(rest).find();
    }

    public static String shortLocation(Map<String, Object> loc, boolean full) {
        String f = Json.str(loc.get("file"));
        long ln = loc.get("line") instanceof Number ? ((Number) loc.get("line")).longValue() : 0;
        long col = loc.get("col") instanceof Number ? ((Number) loc.get("col")).longValue() : 0;
        String pos = (ln > 1 || col > 1) ? ":" + ln + ":" + col : "";
        if (full) return f + pos;
        if (f.contains(" -> ")) {
            String src = f.split(" -> ", 2)[1];
            int at = src.lastIndexOf("://");
            if (at >= 0) src = src.substring(at + 3);
            src = src.replaceAll("^[/.]+", "");
            List<String> parts = new ArrayList<>();
            for (String p : src.split("/")) if (!p.isEmpty() && !p.equals(".")) parts.add(p);
            List<String> tail = parts.size() > 3 ? parts.subList(parts.size() - 3, parts.size()) : parts;
            return "map:" + String.join("/", tail) + pos;
        }
        if (f.contains("[browser runtime]")) return "browser runtime";
        if (f.contains("[inline script")) {
            String base = lastSegment(f.split(" \\[inline", 2)[0]);
            return (base.isEmpty() ? f : base) + " (inline)" + pos;
        }
        String base = lastSegment(f);
        return (base.isEmpty() ? f : base) + pos;
    }

    private static String lastSegment(String f) {
        String s = f.split("\\?", 2)[0];
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        int at = s.lastIndexOf('/');
        return at >= 0 ? s.substring(at + 1) : s;
    }

    static Matcher m(String name, String text) {
        return Rules.re(name).matcher(text);
    }
}
