package jsinv.burp;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

import jsinv.engine.Core;
import jsinv.engine.Finding;
import jsinv.engine.Row;
import jsinv.engine.VulnStore;

/** Every component found so far. All access to rows and index holds {@link #lock}. */
final class Inventory {
    final Object lock = new Object();
    final List<Row> rows = new ArrayList<>();
    private final Map<String, Row> index = new HashMap<>();
    final Set<String> seenUrls = new HashSet<>();
    /** URLs whose analysis has finished (seenUrls is claimed when they are queued). */
    private final Set<String> analysed = java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final Set<String> issued = new HashSet<>();
    /** Bumped by Clear: work queued before it is dropped. */
    volatile int gen;
    /** "In-scope only": a view filter. Rows outside scope are hidden, never deleted. */
    volatile Predicate<String> scope;

    private static String key(String component, String version) {
        return component.toLowerCase() + "\u0000" + version;
    }

    boolean inScope(Row r, Map<String, Boolean> cache) {
        Predicate<String> s = scope;
        if (s == null) return true;
        for (Map<String, Object> loc : r.locations) {
            String url = String.valueOf(loc.get("file")).split(" -> ")[0].strip();
            Boolean in = cache.computeIfAbsent(url, s::test);
            if (in) return true;
        }
        return false;
    }

    /** Rows that pass the scope filter: what exports, issues and sync use. Call under lock. */
    List<Row> scopedRows() {
        Map<String, Boolean> cache = new HashMap<>();
        List<Row> out = new ArrayList<>();
        for (Row r : rows) if (inScope(r, cache)) out.add(r);
        return out;
    }

    List<Row> scopedSnapshot() {
        synchronized (lock) {
            return scopedRows();
        }
    }

    /** Adds findings; returns the vulnerable rows that should get a Burp issue. */
    List<Row> record(List<Finding> findings, Object rr, String origin, int forGen, VulnStore store) {
        List<Row> toRaise = new ArrayList<>();
        synchronized (lock) {
            if (forGen != gen) return toRaise;
            for (Finding f : findings) {
                String comp = f.component == null ? "" : f.component.strip();
                if (comp.isEmpty()) continue;
                String k = key(comp, f.version);
                Row row = index.get(k);
                if (row == null) {
                    row = new Row(comp, f.version, f.confidence);
                    if (store.size() > 0) row.vulns = store.vulnsFor(comp, f.version);
                    row.reqResp = rr;
                    index.put(k, row);
                    rows.add(row);
                }
                row.origins.add(origin);
                if (Core.CONFIDENCE_ORDER.get(f.confidence) < Core.CONFIDENCE_ORDER.get(row.confidence)) {
                    row.confidence = f.confidence;
                }
                row.methods.add(f.method);
                // The same file analysed twice is one location: hits count evidence.
                row.addLocation(f);
                row.touch();
                if (!row.vulns.isEmpty() && !toRaise.contains(row)) toRaise.add(row);
            }
        }
        return toRaise;
    }

    void markAnalysed(String url) {
        analysed.add(url);
    }

    boolean isAnalysed(String url) {
        return analysed.contains(url);
    }

    /** Vulnerable rows with evidence in this response, or in a source it maps. */
    List<Row> vulnerableAt(String url) {
        List<Row> out = new ArrayList<>();
        String viaMap = url + " -> ";
        synchronized (lock) {
            for (Row r : rows) {
                if (r.vulns.isEmpty()) continue;
                for (Map<String, Object> loc : r.locations) {
                    String file = String.valueOf(loc.get("file"));
                    if (file.equals(url) || file.startsWith(viaMap)) {
                        out.add(r);
                        break;
                    }
                }
            }
        }
        return out;
    }

    /** Claims the issue key for a row; false when one was already raised. */
    boolean claimIssue(Row r) {
        synchronized (issued) {
            return issued.add(key(r.component, r.version));
        }
    }

    void releaseIssue(Row r) {
        synchronized (issued) {
            issued.remove(key(r.component, r.version));
        }
    }

    void clear() {
        synchronized (lock) {
            gen++;
            rows.clear();
            index.clear();
            seenUrls.clear();
            analysed.clear();
        }
        synchronized (issued) {
            issued.clear();
        }
    }
}
