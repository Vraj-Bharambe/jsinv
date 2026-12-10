package jsinv.burp;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.swing.table.AbstractTableModel;

import jsinv.engine.Core;
import jsinv.engine.Json;
import jsinv.engine.Row;

/** The findings table: a filtered, scoped view over the inventory. Touch it on the Swing thread. */
final class InventoryModel extends AbstractTableModel {
    static final String[] COLS = {"Component", "Version", "Severity", "CVEs", "Conf", "Hits",
            "Detected via", "Found by", "Location"};
    private final Inventory inv;
    private List<Row> view = new ArrayList<>();
    private String filter = "";

    InventoryModel(Inventory inv) {
        this.inv = inv;
    }

    @Override
    public int getRowCount() {
        return view.size();
    }

    @Override
    public int getColumnCount() {
        return COLS.length;
    }

    @Override
    public String getColumnName(int i) {
        return COLS[i];
    }

    @Override
    public Class<?> getColumnClass(int col) {
        return col == 5 ? Integer.class : String.class;
    }

    Row rowAt(int modelRow) {
        return modelRow >= 0 && modelRow < view.size() ? view.get(modelRow) : null;
    }

    int indexOf(Row r) {
        return view.indexOf(r);
    }

    @Override
    public Object getValueAt(int row, int col) {
        Row r = rowAt(row);
        if (r == null) return "";
        List<Map<String, Object>> vulns = r.vulns;
        switch (col) {
            case 0: return r.component;
            case 1: return r.version.isEmpty() ? "-" : r.version;
            case 2: {
                if (vulns.isEmpty()) return "-";
                String top = Core.severityLabel(Core.maxSeverity(vulns));
                return vulns.size() > 1 ? top + " (" + vulns.size() + ")" : top;
            }
            case 3: {
                // Most severe first, newest first within a tier: the cell shows the first as a chip.
                Map<String, Integer> best = new HashMap<>();
                for (Map<String, Object> v : vulns) {
                    String cve = Json.str(v.get("cve"));
                    if (cve.isEmpty()) continue;
                    int rank = Core.severityRank(v.get("severity"));
                    best.merge(cve, rank, Math::min);
                }
                List<String> cves = new ArrayList<>(best.keySet());
                cves.sort(Comparator.<String>comparingInt(best::get).thenComparing(Comparator.reverseOrder()));
                return String.join(", ", cves);
            }
            case 4: return r.confidence;
            case 5: return r.locations.size();
            case 6: return String.join(", ", r.methods);
            case 7: return r.origins.isEmpty() ? "passive" : String.join(", ", r.origins);
            default: return r.locations.isEmpty() ? "" : Core.shortLocation(r.locations.get(0), true);
        }
    }

    void setFilter(String text) {
        filter = text == null ? "" : text.toLowerCase();
        reindex();
    }

    void reindex() {
        List<Row> next = new ArrayList<>();
        synchronized (inv.lock) {
            Map<String, Boolean> cache = new HashMap<>();
            for (Row r : inv.rows) {
                if (!inv.inScope(r, cache)) continue;
                if (filter.isEmpty() || haystack(r).contains(filter)) next.add(r);
            }
        }
        view = next;
        fireTableDataChanged();
    }

    private static String haystack(Row r) {
        StringBuilder b = new StringBuilder(r.component).append(' ').append(r.version);
        for (String m : r.methods) b.append(' ').append(m);
        for (Map<String, Object> v : r.vulns) b.append(' ').append(Json.str(v.get("cve"))).append(' ').append(Json.str(v.get("id")));
        for (Map<String, Object> loc : r.locations) b.append(' ').append(Json.str(loc.get("file")));
        return b.toString().toLowerCase();
    }

    String detail(Row r) {
        List<String> out = new ArrayList<>();
        out.add(r.component + " " + (r.version.isEmpty() ? "(no version string in the build)" : r.version));
        out.add("confidence  : " + r.confidence);
        out.add("detected via: " + String.join(", ", r.methods));
        out.add("found by    : " + (r.origins.isEmpty() ? "passive" : String.join(", ", r.origins)));
        out.add("");
        out.add("Locations (" + r.locations.size() + "):");
        for (int k = 0; k < Math.min(30, r.locations.size()); k++) {
            Map<String, Object> loc = r.locations.get(k);
            out.add("  " + Core.shortLocation(loc, true) + "  [" + loc.get("method") + "]");
            if (Json.truthy(loc.get("evidence"))) out.add("      " + loc.get("evidence"));
        }
        List<Map<String, Object>> vulns = r.vulns;
        if (!vulns.isEmpty()) {
            out.add("");
            out.add("Known vulnerabilities (max severity: " + Core.severityLabel(Core.maxSeverity(vulns)) + "):");
            for (Map<String, Object> v : vulns) {
                String id = Json.truthy(v.get("cve")) ? Json.str(v.get("cve")) : Json.truthy(v.get("id")) ? Json.str(v.get("id")) : "no CVE";
                out.add(String.format("  [%-8s] %s%s", Core.severityLabel(v.get("severity")), id,
                        Json.truthy(v.get("source")) ? "   via " + v.get("source") : ""));
                if (Json.truthy(v.get("summary"))) out.add("      " + v.get("summary"));
                if (Json.truthy(v.get("below"))) out.add("      fixed in: " + v.get("below"));
            }
        }
        return String.join("\n", out);
    }
}
