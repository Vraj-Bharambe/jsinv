package jsinv.burp;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.RowSorter;
import javax.swing.SortOrder;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.TableColumnModel;
import javax.swing.table.TableRowSorter;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;

import jsinv.engine.Core;
import jsinv.engine.Report;
import jsinv.engine.Row;

/** The "JS Components" suite tab: the same layout as the 2.3 extension. */
final class MainTab {
    final JPanel panel = new JPanel(new BorderLayout());
    private final Jsinv x;
    private final InventoryModel model;
    private JTable table;
    private JLabel status;
    private RawEditor detail;
    private String detailText = "";
    private JTextArea logPane;
    private JTabbedPane tabs;
    private final Map<String, Look.SevCard> cards = new LinkedHashMap<>();
    private Look.TriageBar triage;
    private JCheckBox cbPassive, cbScope, cbMaps, cbIssues, cbManifests, cbChunks;
    private JCheckBoxMenuItem cbDebug, cbSync, cbAutoDb, cbUnsafe;
    private JComboBox<String> hostBox;
    private JTextField fThreads, fDepth, fMax, filter;
    private JButton btnStart, btnStop;
    private static final String PRO_ONLY = "Needs Burp Suite Professional";
    private File exportDir;
    private final AtomicBoolean refreshPending = new AtomicBoolean();

    MainTab(Jsinv x) {
        this.x = x;
        this.model = new InventoryModel(x.inv);
        build();
    }

    // ------------------------------------------------------------------ options (read from any thread)
    boolean passive() { return cbPassive.isSelected(); }
    boolean scopeOnly() { return cbScope.isSelected(); }
    boolean fetchMaps() { return cbMaps.isSelected(); }
    boolean autoIssues() { return cbIssues.isSelected(); }
    boolean debug() { return cbDebug.isSelected(); }
    boolean followUnsafe() { return cbUnsafe.isSelected(); }
    boolean autoDownload() { return cbAutoDb.isSelected(); }
    boolean manifests() { return cbManifests.isSelected(); }
    boolean guessChunks() { return cbChunks.isSelected(); }

    int[] activeOptions() {
        try {
            return new int[]{Math.max(1, Math.min(32, Integer.parseInt(fThreads.getText().strip()))),
                    Math.max(1, Math.min(10, Integer.parseInt(fDepth.getText().strip()))),
                    Math.max(10, Integer.parseInt(fMax.getText().strip()))};
        } catch (NumberFormatException e) {
            return new int[]{8, 4, 1500};
        }
    }

    // ------------------------------------------------------------------ layout
    private static JPanel row(int top, int bottom, boolean line) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.X_AXIS));
        p.setBorder(line ? BorderFactory.createCompoundBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Look.line()),
                BorderFactory.createEmptyBorder(top, 12, bottom, 12)) : BorderFactory.createEmptyBorder(top, 12, bottom, 12));
        p.setAlignmentX(0f);
        return p;
    }

    private static JTextField field(String text, int cols, int width) {
        JTextField f = new JTextField(text, cols);
        f.setMaximumSize(new Dimension(width, 28));
        f.setHorizontalAlignment(SwingConstants.RIGHT);
        f.setFont(Look.mono(12));
        return f;
    }

    private static JLabel small(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(Look.muted());
        l.setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 4));
        return l;
    }

    private void build() {
        JPanel controls = new JPanel();
        controls.setLayout(new BoxLayout(controls, BoxLayout.Y_AXIS));

        // header: what this is, what it is doing, how bad it looks
        JPanel head = row(12, 10, true);
        JPanel titles = new JPanel();
        titles.setLayout(new BoxLayout(titles, BoxLayout.Y_AXIS));
        titles.setOpaque(false);
        JLabel title = new JLabel("JS Component Inventory");
        title.setFont(title.getFont().deriveFont(Font.BOLD, title.getFont().getSize2D() + 3));
        status = new JLabel("Idle  ·  0 components");
        status.setForeground(Look.muted());
        titles.add(title);
        titles.add(Box.createVerticalStrut(2));
        titles.add(status);
        head.add(titles);
        head.add(Box.createHorizontalGlue());
        JPanel summary = new JPanel();
        summary.setLayout(new BoxLayout(summary, BoxLayout.Y_AXIS));
        summary.setOpaque(false);
        JPanel legend = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        legend.setOpaque(false);
        String[][] sevs = {{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
                {"info", "Info"}, {"clean", "No known issue"}};
        for (String[] s : sevs) {
            Look.SevCard c = new Look.SevCard(s[0], s[1]);
            cards.put(s[0], c);
            legend.add(c);
        }
        triage = new Look.TriageBar();
        triage.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0));
        summary.add(legend);
        summary.add(Box.createVerticalStrut(8));
        summary.add(triage);
        summary.setMaximumSize(new Dimension(720, 80));
        head.add(summary);
        controls.add(head);

        // toolbar: capture switches, then everything that loads or leaves
        JPanel r1 = row(8, 8, true);
        cbPassive = new JCheckBox("Passive", true);
        // Off by default: on, with an empty Target > Scope, an import silently discards everything.
        cbScope = new JCheckBox("In-scope only", false);
        cbScope.addActionListener(e -> applyScope());
        cbMaps = new JCheckBox("Fetch .map", true);
        cbIssues = new JCheckBox("Report issues to scanner", !x.community);
        cbIssues.setToolTipText("Vulnerable libraries are reported by Burp's passive scanner (Dashboard and Target > Issues)");
        if (x.community) {
            // Community has no scanner issues: a live toggle would do nothing.
            cbIssues.setEnabled(false);
            cbIssues.setToolTipText(PRO_ONLY + ": Community Edition has no scanner issues");
        }
        cbDebug = new JCheckBoxMenuItem("Debug log", false);
        cbSync = new JCheckBoxMenuItem("Browser sync", false);
        cbSync.addActionListener(e -> Jsinv.thread("jsinv-sync-toggle", () -> x.setSync(cbSync.isSelected())));
        r1.add(Look.sectionLabel("Capture"));
        for (JCheckBox c : new JCheckBox[]{cbPassive, cbScope, cbMaps, cbIssues}) r1.add(c);
        r1.add(Look.vsep());
        List<JMenuItem> imp = new ArrayList<>();
        imp.add(Look.item("Proxy history", e -> x.importHistory(true)));
        imp.add(Look.item("Site map", e -> x.importHistory(false)));
        r1.add(Look.menuButton("Import", imp));
        r1.add(Box.createHorizontalStrut(6));
        cbAutoDb = new JCheckBoxMenuItem("Download missing databases automatically", !"0".equals(x.pref("auto_db")));
        cbAutoDb.addActionListener(e -> x.setPref("auto_db", cbAutoDb.isSelected() ? "1" : "0"));
        cbUnsafe = new JCheckBoxMenuItem("Active scan follows logout/delete links", false);
        List<JMenuItem> db = new ArrayList<>();
        db.add(Look.item("Update databases (retire.js + OSV)", e -> {
            tabs.setSelectedIndex(1);
            x.dbs.update(List.of("retire", "osv"), false);
        }));
        db.add(cbAutoDb);
        db.add(null);
        db.add(Look.item("Load retire.js DB...", e -> load("retire", "Select retire.js jsrepository JSON", "retire.js", false)));
        db.add(Look.item("Load OSV...", e -> load("osv", "Select OSV directory, all.zip, or JSON", "OSV", true)));
        db.add(Look.item("Load Snyk JSON...", e -> load("snyk", "Select Snyk JSON (snyk test --json output)", "Snyk", false)));
        r1.add(Look.menuButton("Databases", db));
        r1.add(Box.createHorizontalStrut(6));
        List<JMenuItem> ex = new ArrayList<>();
        JMenuItem sendIssues = Look.item("Send to Burp Issues", e -> Jsinv.thread("jsinv-issues", x::pushIssues));
        if (x.community) {
            sendIssues.setEnabled(false);
            sendIssues.setToolTipText(PRO_ONLY);
        }
        ex.add(sendIssues);
        ex.add(null);
        ex.add(Look.item("CSV...", e -> exportCsv()));
        ex.add(Look.item("Markdown...", e -> exportMd()));
        r1.add(Look.menuButton("Export", ex));
        r1.add(Box.createHorizontalStrut(6));
        List<JMenuItem> tools = new ArrayList<>();
        tools.add(Look.item("Self-test", e -> {
            tabs.setSelectedIndex(1);
            x.selfTest();
        }));
        tools.add(Look.item("Diagnostics", e -> {
            tabs.setSelectedIndex(1);
            x.diagnostics();
        }));
        tools.add(cbDebug);
        tools.add(cbUnsafe);
        tools.add(null);
        tools.add(cbSync);
        tools.add(Look.item("Copy browser pairing code", e -> Jsinv.thread("jsinv-pair", () -> {
            String code = x.pairingCode();
            if (code != null) {
                SwingUtilities.invokeLater(() -> Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(code), null));
                x.log("[*] pairing code copied to the clipboard");
            }
        })));
        tools.add(null);
        tools.add(Look.item("Clear results", e -> {
            x.clear();
            setDetail("");
        }));
        r1.add(Look.menuButton("Tools", tools));
        r1.add(Box.createHorizontalGlue());
        r1.add(small("Filter"));
        filter = new JTextField("", 18);
        filter.setMaximumSize(new Dimension(260, 28));
        filter.putClientProperty("JTextField.placeholderText", "component, version, CVE, file");
        filter.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { model.setFilter(filter.getText()); }
            public void removeUpdate(DocumentEvent e) { model.setFilter(filter.getText()); }
            public void changedUpdate(DocumentEvent e) { model.setFilter(filter.getText()); }
        });
        r1.add(filter);
        controls.add(r1);

        // active scan: its own row, because it is the one thing that sends traffic
        JPanel r2 = row(8, 8, true);
        r2.add(Look.sectionLabel("Active scan"));
        hostBox = new JComboBox<>();
        hostBox.setEditable(true);
        hostBox.setMaximumSize(new Dimension(320, 28));
        hostBox.setPreferredSize(new Dimension(280, 28));
        r2.add(hostBox);
        r2.add(Box.createHorizontalStrut(4));
        JButton refresh = new JButton("↻");
        refresh.setToolTipText("Refresh hosts from Proxy history");
        refresh.addActionListener(e -> refreshHosts());
        r2.add(refresh);
        r2.add(small("threads"));
        fThreads = field("8", 3, 46);
        r2.add(fThreads);
        r2.add(small("depth"));
        fDepth = field("4", 2, 40);
        r2.add(fDepth);
        r2.add(small("max req"));
        fMax = field("1500", 5, 64);
        r2.add(fMax);
        r2.add(Box.createHorizontalStrut(8));
        cbManifests = new JCheckBox("Manifests/SW", true);
        cbChunks = new JCheckBox("Guess chunks", false);
        r2.add(cbManifests);
        r2.add(cbChunks);
        r2.add(Box.createHorizontalGlue());
        btnStart = new JButton("▶  Start active scan");
        btnStart.setFont(btnStart.getFont().deriveFont(Font.BOLD));
        btnStart.putClientProperty("JButton.buttonType", "default");
        btnStart.addActionListener(e -> x.active.start((String) hostBox.getSelectedItem()));
        btnStop = new JButton("■  Stop");
        btnStop.setEnabled(false);
        btnStop.addActionListener(e -> {
            x.active.stop.set(true);
            x.log("[*] stop requested - finishing in-flight requests");
        });
        r2.add(btnStart);
        r2.add(Box.createHorizontalStrut(6));
        r2.add(btnStop);
        if (x.community) {
            // Crawling a host for scripts is a Professional capability.
            for (java.awt.Component c : r2.getComponents()) {
                c.setEnabled(false);
                if (c instanceof javax.swing.JComponent) ((javax.swing.JComponent) c).setToolTipText(PRO_ONLY);
            }
        }
        controls.add(r2);

        // results
        table = new JTable(model);
        TableRowSorter<InventoryModel> sorter = new TableRowSorter<>(model);
        // Critical > High > Medium > Low > none: alphabetical order would mislead.
        sorter.setComparator(2, (a, b) -> Integer.compare(Core.severityRank(String.valueOf(a).split(" \\(")[0]),
                Core.severityRank(String.valueOf(b).split(" \\(")[0])));
        sorter.setSortKeys(List.of(new RowSorter.SortKey(2, SortOrder.ASCENDING)));
        table.setRowSorter(sorter);
        table.setRowHeight(Math.max(32, table.getFontMetrics(table.getFont()).getHeight() + 14));
        table.setShowVerticalLines(false);
        table.setShowHorizontalLines(true);
        table.setGridColor(Look.line());
        table.setIntercellSpacing(new Dimension(0, 1));
        table.setFillsViewportHeight(true);
        TableColumnModel cm = table.getColumnModel();
        int[] widths = {210, 90, 110, 240, 70, 50, 150, 110, 320};
        for (int i = 0; i < InventoryModel.COLS.length; i++) {
            var col = cm.getColumn(i);
            col.setPreferredWidth(widths[i]);
            if (i == 2) col.setCellRenderer(new Look.SeverityRenderer());
            else if (i == 3) col.setCellRenderer(new Look.CveRenderer());
            else if (i == 1 || i == 8) col.setCellRenderer(new Look.CellRenderer(true, i != 1, false));
            else if (i == 5) col.setCellRenderer(new Look.CellRenderer(true, true, true));
            else if (i == 0) col.setCellRenderer(new Look.CellRenderer(false, false, false));
            else col.setCellRenderer(new Look.CellRenderer(false, true, false));
        }
        // The model keeps COLS order (exports and sorting key off it); the view leads with severity.
        table.moveColumn(2, 0);
        table.getSelectionModel().addListSelectionListener(e -> onSelect());

        // Burp's own editor: its theme, font size and search bar.
        detail = x.api.userInterface().createRawEditor(EditorOptions.READ_ONLY);
        setDetail("Select a component to see its evidence and advisories.");
        logPane = new JTextArea();
        logPane.setEditable(false);
        logPane.setFont(Look.mono(12));
        logPane.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12));
        tabs = new JTabbedPane();
        tabs.addTab("Evidence", detail.uiComponent());
        tabs.addTab("Log", new JScrollPane(logPane));
        JScrollPane scroll = new JScrollPane(table);
        scroll.setBorder(BorderFactory.createEmptyBorder());
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, scroll, tabs);
        split.setResizeWeight(0.62);
        split.setBorder(BorderFactory.createEmptyBorder());
        panel.add(controls, BorderLayout.NORTH);
        panel.add(split, BorderLayout.CENTER);
        refreshTriage();
        refreshHosts();
    }

    // ------------------------------------------------------------------ updates
    void appendLog(String line) {
        SwingUtilities.invokeLater(() -> {
            logPane.append(line + "\n");
            logPane.setCaretPosition(logPane.getDocument().getLength());
        });
    }

    private void onSelect() {
        int vr = table.getSelectedRow();
        if (vr < 0) return;
        Row r = model.rowAt(table.convertRowIndexToModel(vr));
        if (r == null) return;
        String text;
        synchronized (x.inv.lock) {
            text = model.detail(r);
        }
        if (!text.equals(detailText)) setDetail(text);   // unchanged: keep the scroll position
    }

    /** Shows one component's evidence, as selecting its row does. Swing thread. */
    void showDetailFor(String component, String version) {
        String text = null;
        synchronized (x.inv.lock) {
            for (Row r : x.inv.rows) if (r.component.equals(component) && r.version.equals(version)) text = model.detail(r);
        }
        if (text != null) setDetail(text);
    }

    private void setDetail(String text) {
        detailText = text;
        detail.setContents(ByteArray.byteArray(text.getBytes(StandardCharsets.UTF_8)));
        detail.setCaretPosition(0);
    }

    /** Coalesces the many refreshes passive traffic asks for into one per Swing turn. */
    void refreshLater() {
        if (refreshPending.compareAndSet(false, true)) {
            SwingUtilities.invokeLater(() -> {
                refreshPending.set(false);
                refresh();
            });
        }
    }

    private void refresh() {
        // reindex() clears the selection: select the same component again, so
        // passive traffic does not pull the row out from under the reader.
        Row keep = null;
        int vr = table.getSelectedRow();
        if (vr >= 0) keep = model.rowAt(table.convertRowIndexToModel(vr));
        model.reindex();
        if (keep != null) {
            int mi = model.indexOf(keep);
            if (mi >= 0) {
                int vi = table.convertRowIndexToView(mi);
                if (vi >= 0) table.setRowSelectionInterval(vi, vi);
            }
        }
        status.setText(statusText());
        refreshTriage();
    }

    private void refreshTriage() {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (String k : Look.TriageBar.ORDER) counts.put(k, 0);
        for (Row r : x.inv.scopedSnapshot()) {
            String top = r.vulns.isEmpty() ? "" : r.maxSeverity();
            counts.merge(counts.containsKey(top) ? top : "clean", 1, Integer::sum);
        }
        for (Map.Entry<String, Look.SevCard> e : cards.entrySet()) {
            e.getValue().setVisible(counts.get(e.getKey()) > 0);
            e.getValue().setCount(counts.get(e.getKey()));
        }
        triage.setCounts(counts);
        cards.get("clean").getParent().revalidate();
    }

    private String statusText() {
        ActiveScan a = x.active;
        String state = a.running ? "Active scan running" : "Idle";
        StringBuilder extra = new StringBuilder();
        if (a.running || a.done.get() > 0) {
            extra.append("  ·  active: ").append(a.done.get()).append(" requests, ").append(a.found.get()).append(" usable responses");
        }
        if (x.syncOn()) extra.append("  ·  browser sync on :").append(SyncServer.PORT);
        String job = x.dbs.job;
        if (job != null) extra.append("  ·  ").append(job);
        else if (x.store.size() == 0) extra.append("  ·  no vulnerability databases");
        int total = x.inv.rows.size();
        int shown = x.inv.scope != null ? x.inv.scopedSnapshot().size() : total;
        String count = shown != total ? shown + " of " + total + " components in scope" : total + " components";
        return state + "  ·  " + count + "  ·  " + x.inv.seenUrls.size() + " responses analysed" + extra;
    }

    void setStatus(String text) {
        SwingUtilities.invokeLater(() -> status.setText(text != null ? text.strip() : statusText()));
    }

    void setActiveButtons(boolean running) {
        SwingUtilities.invokeLater(() -> {
            btnStart.setEnabled(!running && !x.community);
            btnStop.setEnabled(running);
        });
    }

    void setSyncChecked(boolean on) {
        SwingUtilities.invokeLater(() -> cbSync.setSelected(on));
    }

    void selectHost(String base) {
        SwingUtilities.invokeLater(() -> hostBox.setSelectedItem(base));
    }

    void refreshHosts() {
        Jsinv.thread("jsinv-hosts", () -> {
            if (x.api == null) return;
            Set<String> hosts = x.hostsFromHistory();
            SwingUtilities.invokeLater(() -> {
                Object sel = hostBox.getSelectedItem();
                hostBox.removeAllItems();
                List<String> list = new ArrayList<>(hosts);
                for (String h : list.subList(Math.max(0, list.size() - 60), list.size())) hostBox.addItem(h);
                if (sel != null) hostBox.setSelectedItem(sel);
            });
        });
    }

    /** Ticks or unticks "In-scope only" as a click would. Swing thread. */
    void setScopeOnly(boolean on) {
        cbScope.setSelected(on);
        applyScope();
    }

    private void applyScope() {
        boolean on = cbScope.isSelected();
        x.inv.scope = on ? u -> {
            try {
                return x.api.scope().isInScope(u);
            } catch (RuntimeException e) {
                return false;
            }
        } : null;
        refresh();
        int total = x.inv.rows.size();
        if (on) {
            int shown = x.inv.scopedSnapshot().size();
            x.log("[*] In-scope only: showing " + shown + " of " + total + " components; the other " + (total - shown)
                    + " are hidden, not deleted, and come back when you untick it");
            if (total > 0 && shown == 0) x.log("[!] nothing collected is in Burp's Target > Scope. Is the scope set?");
        } else {
            x.log("[*] In-scope only off: showing all " + total + " components");
        }
    }

    // ------------------------------------------------------------------ files
    private java.awt.Component parent() {
        try {
            return x.api.userInterface().swingUtils().suiteFrame();
        } catch (RuntimeException e) {
            return panel;
        }
    }

    private void load(String kind, String title, String label, boolean dirsToo) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(title);
        if (dirsToo) chooser.setFileSelectionMode(JFileChooser.FILES_AND_DIRECTORIES);
        if (chooser.showOpenDialog(parent()) == JFileChooser.APPROVE_OPTION) {
            x.dbs.loadInBackground(kind, chooser.getSelectedFile().getAbsolutePath(), label);
        }
    }

    /** Save dialog: filters by type, suggests a name, adds the extension, asks before replacing. */
    private String chooseSave(String title, String ext, String kind) {
        JFileChooser chooser = new JFileChooser();
        if (exportDir != null) chooser.setCurrentDirectory(exportDir);
        chooser.setDialogTitle(title);
        chooser.setFileFilter(new FileNameExtensionFilter(kind + " (*." + ext + ")", ext));
        chooser.setSelectedFile(new File(chooser.getCurrentDirectory(), x.exportName(ext)));
        while (true) {
            if (chooser.showSaveDialog(parent()) != JFileChooser.APPROVE_OPTION) return null;
            String path = chooser.getSelectedFile().getAbsolutePath();
            if (!path.toLowerCase().endsWith("." + ext)) path += "." + ext;
            File f = new File(path);
            if (f.exists() && JOptionPane.showConfirmDialog(parent(), f.getName() + " already exists.\nReplace it?", title,
                    JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.YES_OPTION) {
                chooser.setSelectedFile(f);
                continue;
            }
            exportDir = f.getParentFile();
            return path;
        }
    }

    private void write(String path, String text, boolean bom, String label, int count) {
        try {
            byte[] body = text.getBytes(StandardCharsets.UTF_8);
            if (bom) {
                byte[] withBom = new byte[body.length + 3];
                withBom[0] = (byte) 0xEF;
                withBom[1] = (byte) 0xBB;
                withBom[2] = (byte) 0xBF;
                System.arraycopy(body, 0, withBom, 3, body.length);
                body = withBom;
            }
            Files.write(new File(path).toPath(), body);
            x.log("[*] " + label + " written: " + path + " (" + count + " components)");
            setStatus(label + " saved: " + path);
        } catch (IOException e) {
            x.log("[!] " + label + " export failed", e);
            JOptionPane.showMessageDialog(parent(), "Could not write the " + label + " file:\n" + path + "\n\n" + e,
                    "Export failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void exportCsv() {
        String path = chooseSave("Export CSV", "csv", "CSV spreadsheet");
        if (path == null) return;
        List<Row> rows = x.sortedRows();
        // The BOM makes Excel read UTF-8 rather than the local code page.
        String text;
        synchronized (x.inv.lock) {   // passive capture keeps adding locations
            text = Report.csvDocument(rows);
        }
        write(path, text, true, "CSV", rows.size());
    }

    private void exportMd() {
        String path = chooseSave("Export Markdown", "md", "Markdown report");
        if (path == null) return;
        List<Row> rows = x.sortedRows();
        String text;
        synchronized (x.inv.lock) {
            text = x.markdown(rows);
        }
        write(path, text, false, "Markdown", rows.size());
    }
}
