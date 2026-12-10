package jsinv.engine;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * Several databases behind one lookup, de-duplicated by CVE (else advisory id).
 * When two sources disagree the higher severity wins: under-reporting severity
 * in a pentest report is the worse error. Port of core.VulnStore.
 */
public final class VulnStore {
    private volatile List<Object[]> sources = new ArrayList<>();   // [label, VulnSource]

    /** Swap in a newer copy of a source, or remove it with db == null. One assignment. */
    public synchronized VulnStore replace(String label, VulnSource db) {
        List<Object[]> next = new ArrayList<>();
        for (Object[] s : sources) if (!s[0].equals(label)) next.add(s);
        if (db != null) next.add(new Object[]{label, db});
        sources = next;
        return this;
    }

    public int size() {
        return sources.size();
    }

    public List<String> labels() {
        List<String> out = new ArrayList<>();
        for (Object[] s : sources) out.add((String) s[0]);
        return out;
    }

    public List<Object[]> sources() {
        return sources;
    }

    public RetireDB retire() {
        for (Object[] s : sources) if (s[1] instanceof RetireDB) return (RetireDB) s[1];
        return null;
    }

    public List<Map<String, Object>> vulnsFor(String component, String version) {
        Map<String, Map<String, Object>> merged = new LinkedHashMap<>();
        for (Object[] s : sources) {
            String label = (String) s[0];
            List<Map<String, Object>> found;
            try {
                found = ((VulnSource) s[1]).vulnsFor(component, version);
            } catch (RuntimeException e) {
                continue;
            }
            for (Map<String, Object> raw : found) {
                Map<String, Object> v = new LinkedHashMap<>(raw);
                if (!Json.truthy(v.get("source"))) v.put("source", label);
                String key = null;
                for (String c : Json.str(v.get("cve")).split(",")) {
                    if (!c.strip().isEmpty()) {
                        key = c.strip().toUpperCase();
                        break;
                    }
                }
                if (key == null) {
                    String sum = Json.str(v.get("summary"));
                    key = "id:" + (Json.truthy(v.get("id")) ? Json.str(v.get("id")) : sum.substring(0, Math.min(40, sum.length())));
                }
                Map<String, Object> prev = merged.get(key);
                if (prev == null) {
                    merged.put(key, v);
                    continue;
                }
                if (Core.severityRank(v.get("severity")) < Core.severityRank(prev.get("severity"))) {
                    prev.put("severity", v.get("severity"));
                    prev.put("severity_label", Core.severityLabel(v.get("severity")));
                }
                if (Json.str(v.get("cve")).length() > Json.str(prev.get("cve")).length()) prev.put("cve", v.get("cve"));
                if (!Json.truthy(prev.get("below")) && Json.truthy(v.get("below"))) prev.put("below", v.get("below"));
                if (!Json.truthy(prev.get("summary")) && Json.truthy(v.get("summary"))) prev.put("summary", v.get("summary"));
                TreeSet<String> srcs = new TreeSet<>();
                for (String x : Json.str(prev.get("source")).split("\\+")) if (!x.isEmpty()) srcs.add(x);
                if (Json.truthy(v.get("source"))) srcs.add(Json.str(v.get("source")));
                prev.put("source", String.join("+", srcs));
            }
        }
        List<Map<String, Object>> out = new ArrayList<>(merged.values());
        out.sort((a, b) -> {
            int c = Integer.compare(Core.severityRank(a.get("severity")), Core.severityRank(b.get("severity")));
            return c != 0 ? c : Json.str(a.get("cve")).compareTo(Json.str(b.get("cve")));
        });
        return out;
    }
}
