package jsinv.burp;

import java.util.ArrayList;
import java.util.List;
import javax.swing.SwingUtilities;

import jsinv.engine.Report;
import jsinv.engine.Row;

/** Test access to the extension's package-private state. */
public final class Probe {
    private final Jsinv x;

    public Probe(Jsinv x) {
        this.x = x;
    }

    public List<String> components() {
        List<String> out = new ArrayList<>();
        synchronized (x.inv.lock) {
            for (Row r : x.inv.rows) out.add(r.component + " " + r.version);
        }
        return out;
    }

    public boolean seen(String url) {
        synchronized (x.inv.lock) {
            return x.inv.seenUrls.contains(url);
        }
    }

    public String severity(String comp, String ver) {
        synchronized (x.inv.lock) {
            for (Row r : x.inv.rows) if (r.component.equals(comp) && r.version.equals(ver)) return r.maxSeverity();
        }
        return null;
    }

    /** True if the table's text renderer would draw this value as HTML. */
    public boolean rendersHtml(String text) {
        javax.swing.JComponent c = (javax.swing.JComponent) new Look.CellRenderer(false, false, false)
                .getTableCellRendererComponent(new javax.swing.JTable(), text, false, false, 0, 0);
        return c.getClientProperty(javax.swing.plaf.basic.BasicHTML.propertyKey) != null || c.getToolTipText() != null;
    }

    public void loadDb(String kind, String path) {
        x.dbs.loadInBackground(kind, path, kind);
    }

    public boolean hasDb(String kind) {
        return x.store.labels().contains(kind);
    }

    /** Drop a loaded database, so a test can start from an empty store. */
    public void dropDb(String kind) {
        x.store.replace(kind, null);
    }

    /** Databases > Update for OSV, from a test server instead of the real 220 MB archive. */
    public void updateOsvFrom(String url) {
        Databases.SOURCES[1][2] = url;
        x.dbs.update(List.of("osv"), false);
    }

    public boolean updating() {
        return x.dbs.job != null;
    }

    public void rescore() {
        x.rescoreAll("test");
    }

    public void setScopeOnly(boolean on) throws Exception {
        SwingUtilities.invokeAndWait(() -> x.ui.setScopeOnly(on));
    }

    public int scopedCount() {
        return x.inv.scopedSnapshot().size();
    }

    public int totalCount() {
        synchronized (x.inv.lock) {
            return x.inv.rows.size();
        }
    }

    public void activeScan(String base) {
        x.active.start(base);
    }

    public boolean activeRunning() {
        return x.active.running;
    }

    public String pairingCode() {
        return x.pairingCode();
    }

    public String csv() {
        return Report.csvDocument(x.sortedRows());
    }

    public String markdown() {
        return x.markdown(x.sortedRows());
    }

    public String sbom() {
        return jsinv.engine.Json.write(Report.cyclonedx(x.sortedRows(), x.mainHost()));
    }

    public void clear() {
        x.clear();
    }

    public void importHistory() {
        x.importHistory(true);
    }

    public void showDetail(String comp, String ver) {
        x.ui.showDetailFor(comp, ver);
    }
}
