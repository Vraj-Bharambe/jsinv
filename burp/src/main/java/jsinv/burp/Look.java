package jsinv.burp;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JSeparator;
import javax.swing.JTable;
import javax.swing.SwingConstants;
import javax.swing.plaf.basic.BasicHTML;
import javax.swing.UIManager;
import javax.swing.table.DefaultTableCellRenderer;

/**
 * Colours follow Burp's theme (light or dark) and every severity keeps its word,
 * so colour is never the only cue. Everything is painted: Burp shows JLabel HTML
 * as literal text.
 */
final class Look {
    private Look() {
    }

    static Color ui(String key, Color fallback) {
        Color c = UIManager.getColor(key);
        return c != null ? c : fallback;
    }

    static Color fg() {
        return ui("Label.foreground", Color.BLACK);
    }

    static Color bg() {
        return ui("Panel.background", Color.WHITE);
    }

    static boolean dark() {
        Color b = bg();
        return (b.getRed() * 299 + b.getGreen() * 587 + b.getBlue() * 114) / 1000 < 128;
    }

    static Color mix(Color a, Color b, double t) {
        return new Color((int) (a.getRed() + (b.getRed() - a.getRed()) * t),
                (int) (a.getGreen() + (b.getGreen() - a.getGreen()) * t),
                (int) (a.getBlue() + (b.getBlue() - a.getBlue()) * t));
    }

    static Color alpha(Color c, int a) {
        return new Color(c.getRed(), c.getGreen(), c.getBlue(), a);
    }

    private static final Map<String, Color> DARK = Map.of(
            "info", new Color(0x9fb0c3), "critical", new Color(0xff5c7a), "high", new Color(0xff9d4d),
            "medium", new Color(0xf2d367), "low", new Color(0x7fc4d6), "clean", new Color(0x5fd49a));
    private static final Map<String, Color> LIGHT = Map.of(
            "info", new Color(0x52606f), "critical", new Color(0xc2183c), "high", new Color(0xb25a00),
            "medium", new Color(0x8a6d00), "low", new Color(0x27697c), "clean", new Color(0x1a7a4d));

    static Color sev(String key) {
        return (dark() ? DARK : LIGHT).get(key);
    }

    static Color muted() {
        return mix(fg(), bg(), 0.45);
    }

    static Color line() {
        return mix(bg(), fg(), 0.14);
    }

    static Font mono(float size) {
        for (String name : new String[]{"JetBrains Mono", "Cascadia Mono", "Consolas", "Menlo"}) {
            Font f = new Font(name, Font.PLAIN, (int) size);
            if (f.getFamily().equals(name)) return f;
        }
        return new Font(Font.MONOSPACED, Font.PLAIN, (int) size);
    }

    static JLabel sectionLabel(String text) {
        JLabel l = new JLabel(text.toUpperCase());
        l.setFont(l.getFont().deriveFont(Font.BOLD, 10.5f));
        l.setForeground(muted());
        l.setBorder(BorderFactory.createEmptyBorder(0, 2, 0, 8));
        return l;
    }

    static JSeparator vsep() {
        JSeparator s = new JSeparator(SwingConstants.VERTICAL);
        s.setMaximumSize(new Dimension(12, 22));
        s.setPreferredSize(new Dimension(12, 22));
        return s;
    }

    /** A toolbar button that opens a small menu. Items: JMenuItem, or null for a separator. */
    static JButton menuButton(String text, List<JMenuItem> items) {
        JButton btn = new JButton(text + "  ▾");
        JPopupMenu menu = new JPopupMenu();
        for (JMenuItem it : items) {
            if (it == null) menu.addSeparator();
            else menu.add(it);
        }
        btn.addActionListener(e -> menu.show(btn, 0, btn.getHeight()));
        return btn;
    }

    static JMenuItem item(String label, Consumer<Object> action) {
        JMenuItem it = new JMenuItem(label);
        it.addActionListener(e -> action.accept(e));
        return it;
    }

    static void aa(Graphics2D g) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
    }

    static double capHeight(FontMetrics fm) {
        return fm.getFont().createGlyphVector(fm.getFontRenderContext(), "H").getVisualBounds().getHeight();
    }

    /** (top, bottom) padding that centres capital letters rather than the ascent box. */
    static int[] capPad(Component c, Font font) {
        FontMetrics fm = c.getFontMetrics(font);
        int shift = (int) Math.round(capHeight(fm) - (fm.getAscent() - fm.getDescent()));
        return shift > 0 ? new int[]{shift, 0} : new int[]{0, -shift};
    }

    /** A rounded chip, centred in a row h high; returns its width. */
    static int chip(Graphics2D g, int x, int h, String text, Font font, Color fgc, Color fill, Color edge,
                    boolean dashed, Color dot) {
        FontMetrics fm = g.getFontMetrics(font);
        int pad = dot == null ? 8 : 9;
        int inner = fm.stringWidth(text) + (dot != null ? 13 : 0);
        int w = inner + pad * 2, ch = Math.min(h - 6, fm.getHeight() + 6);
        int y = (h - ch) / 2;
        if (fill != null) {
            int arc = dot != null ? ch : 8;
            g.setColor(fill);
            g.fillRoundRect(x, y, w, ch, arc, arc);
        }
        if (edge != null) {
            Graphics2D g2 = (Graphics2D) g.create();
            if (dashed) {
                g2.setStroke(new BasicStroke(1f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND, 10f, new float[]{3f, 3f}, 0f));
            }
            g2.setColor(edge);
            g2.drawRoundRect(x, y, w - 1, ch - 1, 8, 8);
            g2.dispose();
        }
        int tx = x + pad;
        if (dot != null) {
            g.setColor(dot);
            g.fillOval(tx, y + (ch - 7) / 2, 7, 7);
            tx += 13;
        }
        g.setFont(font);
        g.setColor(fgc);
        g.drawString(text, tx, y + (int) Math.round((ch + capHeight(fm)) / 2.0));
        return w;
    }

    // ------------------------------------------------------------------ renderers
    /** A tinted pill with a dot and the word; rows without advisories stay quiet. */
    static final class SeverityRenderer extends DefaultTableCellRenderer {
        private String word = "";
        private Color color;
        private Font bold;

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean sel, boolean focus, int row, int col) {
            super.getTableCellRendererComponent(table, value, sel, focus, row, col);
            String text = value == null ? "-" : value.toString();
            word = text.split(" \\(")[0];
            color = sev(word.toLowerCase());
            bold = table.getFont().deriveFont(Font.BOLD);
            setIcon(null);
            setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 6));
            if (color == null) {
                setText("—");
                if (!sel) setForeground(muted());
                setToolTipText(null);
            } else {
                setText("");
                String n = text.substring(word.length()).replaceAll("[ ()]", "");
                setToolTipText(n.isEmpty() ? word : word + " - " + n + " advisories");
            }
            return this;
        }

        @Override
        protected void paintComponent(Graphics g0) {
            Graphics2D g = (Graphics2D) g0.create();
            g.setColor(getBackground());
            g.fillRect(0, 0, getWidth(), getHeight());
            aa(g);
            if (color == null) {
                FontMetrics fm = g.getFontMetrics(getFont());
                g.setFont(getFont());
                g.setColor(getForeground());
                g.drawString(getText(), 12, (int) Math.round((getHeight() + capHeight(fm)) / 2.0));
            } else {
                chip(g, 8, getHeight(), word, bold, color, alpha(color, 56), null, false, color);
            }
            g.dispose();
        }
    }

    /** The most severe CVE as an outlined chip plus a dashed "+N"; the full list is in the tooltip. */
    static final class CveRenderer extends DefaultTableCellRenderer {
        private String[] cves = new String[0];
        private boolean sel;

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean sel, boolean focus, int row, int col) {
            super.getTableCellRendererComponent(table, value, sel, focus, row, col);
            String v = value == null ? "" : value.toString();
            cves = v.isEmpty() ? new String[0] : v.split(", ");
            this.sel = sel;
            setText("");
            setToolTipText(cves.length > 1 ? v : null);
            return this;
        }

        @Override
        protected void paintComponent(Graphics g0) {
            Graphics2D g = (Graphics2D) g0.create();
            g.setColor(getBackground());
            g.fillRect(0, 0, getWidth(), getHeight());
            if (cves.length > 0) {
                aa(g);
                Color edge = mix(bg(), fg(), 0.30), main = mix(fg(), bg(), 0.12), extra = muted();
                if (sel) {
                    main = extra = getForeground();
                    edge = alpha(main, 120);
                }
                int h = getHeight();
                int x = 8 + chip(g, 8, h, cves[0], mono(12), main, null, edge, false, null) + 5;
                if (cves.length > 1) chip(g, x, h, "+" + (cves.length - 1), mono(12), extra, null, edge, true, null);
            }
            g.dispose();
        }
    }

    /** Padding everywhere; monospace where alignment matters; muted extras. */
    static final class CellRenderer extends DefaultTableCellRenderer {
        private final boolean monoFont, mutedText;

        CellRenderer(boolean mono, boolean muted, boolean right) {
            this.monoFont = mono;
            this.mutedText = muted;
            if (right) setHorizontalAlignment(SwingConstants.RIGHT);
            // Cells hold page-chosen text: rendered as HTML, an <img> in it is fetched outside Burp.
            putClientProperty("html.disable", Boolean.TRUE);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean sel, boolean focus, int row, int col) {
            super.getTableCellRendererComponent(table, value, sel, focus, row, col);
            Font font = monoFont ? mono(12) : table.getFont();
            int[] pad = capPad(this, font);
            setBorder(BorderFactory.createEmptyBorder(pad[0], 8, pad[1], 10));
            setFont(font);
            String text = value == null ? "" : value.toString();
            if (!sel && (mutedText || text.equals("-") || text.isEmpty())) setForeground(muted());
            setToolTipText(text.length() > 30 && !BasicHTML.isHTMLString(text) ? text : null);   // tooltips render HTML too
            return this;
        }
    }

    /** Proportional severity strip: the same verdict the browser popup shows. */
    static final class TriageBar extends JPanel {
        static final String[] ORDER = {"critical", "high", "medium", "low", "info", "clean"};
        private Map<String, Integer> counts = new LinkedHashMap<>();

        TriageBar() {
            setOpaque(false);
            setPreferredSize(new Dimension(320, 6));
            setMaximumSize(new Dimension(10000, 6));
        }

        void setCounts(Map<String, Integer> c) {
            counts = c;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g0) {
            Graphics2D g = (Graphics2D) g0.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            int total = counts.values().stream().mapToInt(Integer::intValue).sum();
            if (total == 0) {
                g.setColor(line());
                g.fillRoundRect(0, 0, w, h, h, h);
                g.dispose();
                return;
            }
            List<String> keys = new java.util.ArrayList<>();
            for (String k : ORDER) if (counts.getOrDefault(k, 0) > 0) keys.add(k);
            int gap = 2, avail = w - gap * (keys.size() - 1), x = 0;
            for (int i = 0; i < keys.size(); i++) {
                String k = keys.get(i);
                int seg = i == keys.size() - 1 ? avail - x + gap * i
                        : Math.max(4, (int) Math.round(avail * counts.get(k) / (double) total));
                Color c = sev(k);
                if (k.equals("clean")) c = mix(c, bg(), 0.55);
                g.setColor(c);
                g.fillRoundRect(x, 0, seg, h, h, h);
                x += seg + gap;
            }
            g.dispose();
        }
    }

    /** One severity count as a tinted card with an accent edge, big number and word. */
    static final class SevCard extends JPanel {
        private final String key, word;
        private int count;

        SevCard(String key, String word) {
            this.key = key;
            this.word = word;
            setOpaque(false);
            setToolTipText(word);
        }

        void setCount(int n) {
            count = n;
            repaint();
        }

        private Font[] fonts() {
            Font base = UIManager.getFont("Label.font");
            if (base == null) base = new Font(Font.DIALOG, Font.PLAIN, 13);
            return new Font[]{base.deriveFont(Font.BOLD, base.getSize2D() + 7), base};
        }

        @Override
        public Dimension getPreferredSize() {
            Font[] f = fonts();
            FontMetrics big = getFontMetrics(f[0]), small = getFontMetrics(f[1]);
            int w = Math.max(big.stringWidth(String.valueOf(count)), small.stringWidth(word));
            return new Dimension(Math.max(96, w + 30), big.getHeight() + small.getHeight() + 8);
        }

        @Override
        public Dimension getMaximumSize() {
            return getPreferredSize();
        }

        @Override
        protected void paintComponent(Graphics g0) {
            Graphics2D g = (Graphics2D) g0.create();
            aa(g);
            int w = getWidth(), h = getHeight();
            Color c = sev(key);
            g.setColor(alpha(c, 40));
            g.fillRoundRect(0, 0, w - 1, h - 1, 10, 10);
            g.setColor(alpha(c, 90));
            g.drawRoundRect(0, 0, w - 1, h - 1, 10, 10);
            g.setColor(c);
            g.fillRoundRect(0, 0, 4, h, 4, 4);
            Font[] f = fonts();
            FontMetrics big = g.getFontMetrics(f[0]), small = g.getFontMetrics(f[1]);
            g.setFont(f[0]);
            g.drawString(String.valueOf(count), 14, 3 + big.getAscent());
            g.setFont(f[1]);
            g.setColor(fg());
            g.drawString(word, 14, 3 + big.getHeight() + small.getAscent() - 1);
            g.dispose();
        }
    }
}
