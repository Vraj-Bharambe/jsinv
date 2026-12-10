package jsinv.engine;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** One component/version pair with all its evidence: a line in the findings table. */
public final class Row {
    public final String component;
    public final String version;
    public String confidence;
    public final TreeSet<String> methods = new TreeSet<>();
    public final TreeSet<String> origins = new TreeSet<>();
    public final List<Map<String, Object>> locations = new ArrayList<>();
    public volatile List<Map<String, Object>> vulns = new ArrayList<>();
    /** The Burp message that showed it (a temp-file copy), kept as Object so the engine has no Burp types. */
    public Object reqResp;
    final Set<String> seenLocs = new HashSet<>();

    public Row(String component, String version, String confidence) {
        this.component = component;
        this.version = version;
        this.confidence = confidence;
    }

    /** Adds a location unless this exact one is known; false when it was a repeat. */
    public boolean addLocation(Finding f) {
        String key = f.file + "\u0000" + f.line + "\u0000" + f.col + "\u0000" + f.method;
        if (!seenLocs.add(key) || locations.size() >= 200) return false;
        Map<String, Object> loc = new java.util.LinkedHashMap<>();
        loc.put("file", f.file);
        loc.put("line", f.line);
        loc.put("col", f.col);
        loc.put("evidence", f.evidence);
        loc.put("method", f.method);
        locations.add(loc);
        return true;
    }

    public String maxSeverity() {
        return Core.maxSeverity(vulns);
    }
}
