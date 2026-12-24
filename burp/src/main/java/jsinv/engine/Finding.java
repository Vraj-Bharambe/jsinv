package jsinv.engine;

import java.util.LinkedHashMap;
import java.util.Map;

/** One detection hit: a component (and maybe a version) at one place in one file. */
public final class Finding {
    public final String component;
    public final String version;
    public final String file;
    public final int line;
    public final int col;
    public final String evidence;
    public final String method;
    public final String confidence;

    public Finding(String component, String version, String file, int line, int col,
                   String evidence, String method, String confidence) {
        String[] settled = Core.settle(component, Core.cleanVersion(version));
        this.component = settled[0];
        this.version = settled[1];
        this.file = file;
        this.line = line;
        this.col = col;
        this.evidence = evidence;
        this.method = method;
        this.confidence = confidence;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("component", component);
        m.put("version", version);
        m.put("file", file);
        m.put("line", line);
        m.put("col", col);
        m.put("evidence", evidence);
        m.put("method", method);
        m.put("confidence", confidence);
        return m;
    }
}
