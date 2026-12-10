package jsinv.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The regression suite jsinv.py --selftest runs, over the same fixtures (from
 * rules.json). Passing it is the proof that this engine matches the CLI.
 *
 *   java -cp jsinv-montoya.jar jsinv.engine.SelfTest
 */
public final class SelfTest {
    public int passed, failed;
    public final List<String> lines = new ArrayList<>();

    private static String pad(String s) {
        return String.format("%-26s", s);
    }

    private void ok(String label, String text) {
        passed++;
        lines.add("ok    " + pad(label) + " " + text);
    }

    private void fail(String label, String text) {
        failed++;
        lines.add("FAIL  " + pad(label) + " " + text);
    }

    public static SelfTest run() {
        SelfTest t = new SelfTest();
        for (Object o : Rules.SELFTEST) {
            Map<String, Object> c = Json.obj(o);
            String label = Json.str(c.get("label")), input = Json.str(c.get("input")), mode = Json.str(c.get("mode"));
            List<Finding> found = mode.equals("text") ? Detect.detect(input, "selftest", false)
                    : mode.equals("html") ? Detect.detectHtmlExtras(input, "selftest") : Detect.detectPath(input);
            Set<String> got = new TreeSet<>();
            for (Finding f : found) got.add(f.component + " " + f.version);
            List<String> problems = new ArrayList<>();
            List<String> shown = new ArrayList<>();
            for (Object e : Json.arr(c.get("expect"))) {
                List<Object> p = Json.arr(e);
                String key = Json.str(p.get(0)) + " " + Json.str(p.get(1));
                shown.add(key.strip());
                if (!got.contains(key)) problems.add("missing " + Json.str(p.get(0)) + " "
                        + (Json.str(p.get(1)).isEmpty() ? "(no version)" : Json.str(p.get(1))));
            }
            for (Object e : Json.arr(c.get("forbid"))) {
                List<Object> p = Json.arr(e);
                String key = Json.str(p.get(0)) + " " + Json.str(p.get(1));
                if (got.contains(key)) problems.add("false positive " + key);
            }
            if (problems.isEmpty()) t.ok(label, shown.isEmpty() ? "(no match expected)" : String.join(", ", shown));
            else {
                t.fail(label, String.join("; ", problems));
                t.lines.add("      got: " + (got.isEmpty() ? "nothing" : String.join(", ", got)));
            }
        }
        for (Object o : Rules.REDIRECT_SELFTEST) {
            Map<String, Object> c = Json.obj(o);
            Set<String> got = Detect.extractRedirects(Json.str(c.get("input")));
            List<String> missing = new ArrayList<>();
            List<Object> expect = Json.arr(c.get("expect"));
            for (Object e : expect) if (!got.contains(Json.str(e))) missing.add(Json.str(e));
            String label = Json.str(c.get("label"));
            if (!missing.isEmpty() || (expect.isEmpty() && !got.isEmpty())) t.fail(label, "missing=" + missing + " got=" + got);
            else t.ok(label, got.isEmpty() ? "(none expected)" : String.join(", ", got));
        }
        for (Object o : Rules.SEVERITY_SELFTEST) {
            Map<String, Object> c = Json.obj(o);
            String got = Core.severityLabel(c.get("input")), want = Json.str(c.get("expect"));
            if (got.equals(want)) t.ok(Json.str(c.get("label")), got);
            else t.fail(Json.str(c.get("label")), "expected " + want + " got " + got);
        }

        OsvDB osv = new OsvDB();
        osv.addRecord(Json.parse("{\"id\":\"GHSA-p6mc-m468-83gg\",\"aliases\":[\"CVE-2020-8203\"],"
                + "\"summary\":\"Prototype pollution in lodash\",\"database_specific\":{\"severity\":\"HIGH\"},"
                + "\"affected\":[{\"package\":{\"name\":\"lodash\",\"ecosystem\":\"npm\"},"
                + "\"ranges\":[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"4.17.19\"}]}]}]}"));
        String[][] osvCases = {{"osv fixed range vulnerable", "4.17.15", "1"}, {"osv fixed range patched", "4.17.19", ""},
                {"osv fixed range above", "4.17.21", ""}};
        for (String[] c : osvCases) {
            List<Map<String, Object>> hits = osv.vulnsFor("Lodash", c[1]);
            boolean should = !c[2].isEmpty();
            if (!hits.isEmpty() != should) t.fail(c[0], "expected hit=" + should + " got " + hits.size());
            else if (!hits.isEmpty() && (!"high".equals(hits.get(0).get("severity"))
                    || !Json.str(hits.get(0).get("cve")).contains("CVE-2020-8203"))) t.fail(c[0], "wrong record: " + hits.get(0));
            else t.ok(c[0], hits.isEmpty() ? "not vulnerable" : hits.get(0).get("cve") + " " + hits.get(0).get("severity_label"));
        }

        OsvDB vec = new OsvDB();
        vec.addRecord(Json.parse("{\"id\":\"GHSA-vector-only\",\"aliases\":[\"CVE-2024-0001\"],\"summary\":\"Vector-only advisory\","
                + "\"severity\":[{\"type\":\"CVSS_V3\",\"score\":\"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\"}],"
                + "\"affected\":[{\"package\":{\"name\":\"lodash\",\"ecosystem\":\"npm\"},"
                + "\"ranges\":[{\"type\":\"SEMVER\",\"events\":[{\"introduced\":\"0\"},{\"fixed\":\"5.0.0\"}]}]}]}"));
        List<Map<String, Object>> vh = vec.vulnsFor("Lodash", "4.17.15");
        if (vh.size() == 1 && "critical".equals(vh.get(0).get("severity"))) t.ok("osv vector-only severity", vh.get(0).get("severity_label") + " from vector");
        else t.fail("osv vector-only severity", "got " + vh);

        SnykDB snyk = new SnykDB();
        snyk.ingest(Json.parse("{\"vulnerabilities\":[{\"packageName\":\"jquery\",\"severity\":\"medium\","
                + "\"id\":\"SNYK-JS-JQUERY-174006\",\"title\":\"Cross-site Scripting (XSS)\",\"fixedIn\":[\"3.5.0\"],"
                + "\"identifiers\":{\"CVE\":[\"CVE-2020-11022\"]},\"semver\":{\"vulnerable\":[\">=1.2.0 <3.5.0\"]},\"cvssScore\":6.1}]}"));
        String[][] snykCases = {{"snyk semver vulnerable", "1.12.4", "1"}, {"snyk semver patched", "3.5.1", ""}};
        for (String[] c : snykCases) {
            List<Map<String, Object>> hits = snyk.vulnsFor("jQuery", c[1]);
            boolean should = !c[2].isEmpty();
            if (!hits.isEmpty() != should) t.fail(c[0], "expected hit=" + should + " got " + hits.size());
            else t.ok(c[0], hits.isEmpty() ? "not vulnerable" : hits.get(0).get("severity_label") + " " + hits.get(0).get("cve"));
        }

        VulnStore store = new VulnStore().replace("osv", osv).replace("snyk", snyk);
        List<Map<String, Object>> merged = store.vulnsFor("Lodash", "4.17.15");
        if (merged.size() == 1 && "high".equals(merged.get(0).get("severity"))) t.ok("multi-source merge", "merged from " + merged.get(0).get("source"));
        else t.fail("multi-source merge", "got " + merged);

        t.lines.add("");
        t.lines.add(t.passed + " passed, " + t.failed + " failed, " + Rules.SIGNATURES.size() + " signatures, "
                + Rules.MARKERS.size() + " markers (core " + Rules.CORE_VERSION + ", java engine)");
        return t;
    }

    public static void main(String[] args) {
        SelfTest t = run();
        System.out.println(String.join("\n", t.lines));
        System.exit(t.failed == 0 ? 0 : 1);
    }
}
