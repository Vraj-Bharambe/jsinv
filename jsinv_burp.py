# -*- coding: utf-8 -*-
"""
Vulnerable JS Library Scanner - Burp Suite extension, Python build (Jython 2.7)

Imports jsinv_core.py - the SAME detection engine the CLI uses. Keep both files
in the same folder. The Java build (burp/, jsinv-montoya.jar) is the main one;
load one of the two, not both.

MODES
  Passive  every JS/HTML/CSS/JSON response through Burp is fingerprinted.
  Import   pull in everything already in Proxy history or the Site map.
  Active   re-walk a host using your CURRENT session (freshest cookies/auth seen
           for that host, falling back to Burp's cookie jar), and hunt the files
           that enumerate an app's assets - service workers, asset manifests,
           Next.js build manifests, sourcemaps, webpack chunk maps. This is how
           you reach libraries that only load after a specific user action.
           GET only: no state-changing requests are ever sent.

OUTPUT   live table in this tab + Burp scan issues (one per vulnerable component,
         plus an informational issue carrying the whole inventory).

INSTALL
  1. Jython standalone 2.7.4 JAR:
     https://repo1.maven.org/maven2/org/python/jython-standalone/2.7.4/jython-standalone-2.7.4.jar
  2. Burp -> Settings -> Extensions -> Python environment -> that JAR
  3. Extensions -> Add -> Python -> this file (jsinv_core.py beside it)
  4. The retire.js and OSV databases download by themselves on first load.

Only use against systems you are authorised to test.
"""

import json
import os
import sys
import threading
import time

try:
    from Queue import Queue, Empty, Full
except ImportError:
    from queue import Queue, Empty, Full

# jsinv_core.py lives next to this file
try:
    _HERE = os.path.dirname(os.path.abspath(__file__))
except NameError:
    _HERE = os.getcwd()
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import jsinv_core as core          # noqa: E402

try:
    from burp import (IBurpExtender, IHttpListener, ITab, IScanIssue,
                      IContextMenuFactory, IExtensionStateListener)
    from javax.swing import (JPanel, JTable, JScrollPane, JButton, JCheckBox, JLabel,
                             JTextField, JSplitPane, JTextArea, JFileChooser, JMenuItem,
                             JComboBox, JTabbedPane, BoxLayout, BorderFactory,
                             SwingUtilities, JPopupMenu, JCheckBoxMenuItem, JSeparator,
                             SwingConstants, UIManager, Box, Icon, RowSorter, SortOrder)
    from javax.swing.table import (AbstractTableModel, TableRowSorter,
                                   DefaultTableCellRenderer)
    from javax.swing.event import DocumentListener
    from javax.swing.plaf.basic import BasicHTML
    from java.awt import (BorderLayout, Dimension, Font, Color, RenderingHints,
                          FlowLayout, BasicStroke)
    from java.util import ArrayList, Comparator
    from java.net import URL
    from java.lang import Throwable
    from java.io import File
    from javax.swing import JOptionPane
    from javax.swing.filechooser import FileNameExtensionFilter
    BURP = True
except ImportError:
    BURP = False


# ===================================================================== discovery
import io                                                           # noqa: E402
import re                                                           # noqa: E402

# Quotes are optional in HTML, and minifiers drop them: <script src=/app.js>.
_ATTR = r'\s*=\s*(?:(["\'])(.*?)\1|([^\s"\'>]+))'
RE_SCRIPT_SRC = re.compile(r'<script\b[^>]*?\bsrc' + _ATTR, re.I | re.S)
RE_LINK_HREF = re.compile(r'<link\b[^>]*?\bhref' + _ATTR, re.I | re.S)
RE_A_HREF = re.compile(r'<a\b[^>]*?\bhref' + _ATTR, re.I | re.S)
RE_ES_IMPORT = re.compile(r'\bimport\s+(?:[\w*{}$,\s]+?\s+from\s+)?["\']([^"\']{1,400})["\']')
RE_DYN_IMPORT = re.compile(r'\bimport\s*\(\s*["\']([^"\']{1,400})["\']\s*\)')
RE_REQUIRE = re.compile(r'\brequire\s*\(\s*["\']([^"\']{1,400})["\']\s*\)')
RE_IMPORTSCRIPTS = re.compile(r'\bimportScripts\s*\(\s*["\']([^"\']{1,400})["\']')
RE_WORKER = re.compile(r'\bnew\s+(?:Shared)?Worker\s*\(\s*["\']([^"\']{1,400})["\']')
RE_STR_ASSET = re.compile(
    r'["\'`]([^"\'`\s<>()]{2,300}?\.(?:m?js|cjs|css|json|wasm|map)(?:\?[^"\'`\s<>()]{0,120})?)["\'`]', re.I)
RE_PUBLIC_PATH = re.compile(r'\.p\s*=\s*["\']([^"\']{0,200})["\']')
RE_MAP_LITERAL = re.compile(
    r'\{((?:\s*(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\'|\d{1,6})\s*:\s*'
    r'(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\')\s*,){1,}\s*'
    r'(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\'|\d{1,6})\s*:\s*'
    r'(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\')\s*)\}')
RE_MAP_PAIR = re.compile(
    r'(?:"([^"\n]{1,120})"|\'([^\'\n]{1,120})\'|(\d{1,6}))\s*:\s*(?:"([^"\n]{1,120})"|\'([^\'\n]{1,120})\')')
RE_NEXT_BUILDID = re.compile(r'"buildId"\s*:\s*"([\w\-]{1,60})"')

MANIFEST_PATHS = [
    "/asset-manifest.json", "/build-manifest.json", "/manifest.json",
    "/static/asset-manifest.json", "/static/js/manifest.json", "/assets/manifest.json",
    "/precache-manifest.js", "/sw.js", "/service-worker.js", "/serviceworker.js",
    "/mix-manifest.json", "/rev-manifest.json", "/webpack-assets.json",
    "/.vite/manifest.json", "/dist/.vite/manifest.json", "/build/manifest.json",
]

try:
    basestring
except NameError:
    basestring = str


def extract_links(body, kind):
    links = set()
    if not body:
        return links
    if kind == "json":
        try:
            json.loads(body)
            return links  # its values come from extract_manifest_assets; keys are names, not paths
        except ValueError:
            pass
    if kind == "html":
        for rx in (RE_SCRIPT_SRC, RE_LINK_HREF, RE_A_HREF):
            for m in rx.finditer(body):
                links.add(m.group(2) or m.group(3) or "")
    for rx in (RE_ES_IMPORT, RE_DYN_IMPORT, RE_REQUIRE, RE_IMPORTSCRIPTS, RE_WORKER):
        for m in rx.finditer(body):
            t = m.group(1)
            if t.startswith((".", "/", "http:", "https:", "//")) or t.endswith((".js", ".mjs", ".css")):
                links.add(t)
    for m in RE_STR_ASSET.finditer(body):
        if not m.group(1).startswith("data:"):
            links.add(m.group(1))
    m = core.RE_SOURCEMAP.search(body)
    if m and not m.group(1).startswith("data:"):
        links.add(m.group(1))
    return links


def extract_manifest_assets(body):
    out = set()
    if not body:
        return out
    try:
        stack = [json.loads(body)]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)
            elif isinstance(cur, basestring) and re.search(r'\.(?:m?js|css|json|map)(?:\?|$)', cur, re.I):
                out.add(cur)
        return out  # JSON keys are names ("742.chunk.js"), not paths: skip the sweep
    except Exception:
        pass
    for m in re.finditer(r'["\']([^"\']{2,300}?\.(?:m?js|css|json|map)(?:\?[^"\']{0,80})?)["\']', body):
        out.add(m.group(1))
    return out


def guess_webpack_chunks(body, limit=500):
    cands = set()
    if not body or ("webpack" not in body and "__webpack_require__" not in body):
        return cands
    pubs = set(m.group(1) for m in RE_PUBLIC_PATH.finditer(body))
    pubs.add("/")
    maps = []
    for m in RE_MAP_LITERAL.finditer(body):
        pairs = {}
        for pm in RE_MAP_PAIR.finditer(m.group(1)):
            k = pm.group(1) or pm.group(2) or pm.group(3)
            v = pm.group(4) or pm.group(5)
            if k is not None and v is not None:
                pairs[k] = v
        if 2 <= len(pairs) <= 600:
            maps.append(pairs)
    for pub in list(pubs)[:4]:
        for pairs in maps:
            vals = list(pairs.values())
            if not vals:
                continue
            hashish = sum(1 for v in vals if re.match(r'^[0-9a-f]{8,32}$', v)) > len(vals) * 0.6
            for k in pairs:
                v = pairs[k]
                if hashish:
                    cands.add(pub + "%s.%s.js" % (k, v))
                    cands.add(pub + "static/js/%s.%s.chunk.js" % (k, v))
                elif v.lower().endswith((".js", ".mjs")):
                    cands.add(pub + v)
                else:
                    cands.add(pub + v + ".js")
                    cands.add(pub + "js/" + v + ".js")
        for a in maps:
            for b in maps:
                if a is b:
                    continue
                shared = set(a.keys()) & set(b.keys())
                if len(shared) < 2:
                    continue
                for k in list(shared)[:200]:
                    if re.match(r'^[0-9a-f]{8,32}$', b[k]) and not re.match(r'^[0-9a-f]{8,32}$', a[k]):
                        cands.add(pub + "static/js/%s.%s.chunk.js" % (a[k], b[k]))
                        cands.add(pub + "%s.%s.js" % (a[k], b[k]))
    return set(list(cands)[:limit])


# ===================================================================== Burp glue
# =========================================================================== browser sync
# The browser extension pulls Burp's findings from here, so the inventory Burp built
# shows up beside the page you are looking at. Read-only, loopback-only, token-gated:
# any web page can send a request to 127.0.0.1 too, but it cannot read the reply
# (no CORS headers are ever sent) and it cannot present the token.
try:
    from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer
    from SocketServer import ThreadingMixIn
except ImportError:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from socketserver import ThreadingMixIn
import binascii                                                      # noqa: E402
import hmac                                                          # noqa: E402

SYNC_PORT = 27850

# ===================================================================== databases
# The two free sources, fetched straight from their publishers - the same URLs the
# browser extension uses. Snyk stays a manual load: its data is not downloadable.
DB_SOURCES = (
    ("retire", "retire.js",
     "https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v2.json",
     "jsrepository-v2.json"),
    ("osv", "OSV", "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
     "osv-npm.zip"),
)
RETIRE_NAMES = ("jsrepository-v2.json", "jsrepository.json", "jsrepository-v3.json")
OSV_NAMES = ("osv-npm", "osv_npm", "osv")
SNYK_NAMES = ("snyk.json", "snyk-export.json", "snyk-db.json")


class OsvDB(core.OsvDB):
    """Reads the archive with Java's unzip: Jython's zipfile module took over two
    minutes on the 220 MB npm archive, this takes seconds."""

    def _load_zip(self, path):
        import jarray
        from java.io import ByteArrayOutputStream
        from java.util.zip import ZipFile
        zf = ZipFile(path)
        buf = jarray.zeros(65536, "b")
        try:
            entries = zf.entries()
            while entries.hasMoreElements():
                entry = entries.nextElement()
                name = entry.getName().lower()
                # malicious-package records, most of the archive, are ignored by the engine
                if not name.endswith(".json") or name.startswith("mal-"):
                    continue
                stream, out = zf.getInputStream(entry), ByteArrayOutputStream()
                try:
                    while True:
                        n = stream.read(buf)
                        if n < 0:
                            break
                        out.write(buf, 0, n)
                finally:
                    stream.close()
                try:
                    self.add_record(json.loads(out.toString("UTF-8")))
                except Exception:
                    continue
        finally:
            zf.close()


def h(value):
    """Text for Burp issue HTML. Component names and evidence come from the target
    (a generator meta tag, a banner), so they are escaped, never trusted as markup."""
    value = core._u(value) if isinstance(value, bytes) else value
    value = u"" if value is None else u"%s" % value
    return (value.replace(u"&", u"&amp;").replace(u"<", u"&lt;")
            .replace(u">", u"&gt;").replace(u'"', u"&quot;"))


def db_dir():
    """Where Databases > Update keeps what it downloads: ~/.jsinv"""
    return os.path.join(os.path.expanduser("~"), ".jsinv")


def download_file(url, dest, progress=None, stopped=None):
    """Stream url to a temporary file beside dest, so an interrupted download
    never replaces a good copy; returns its path. It keeps dest's extension
    (osv-npm.download.zip): the loaders tell a zip from JSON by it. Java
    networking: Jython's own HTTPS is shaky."""
    import jarray
    from java.io import FileOutputStream
    from java.net import URL as JURL
    conn = JURL(url).openConnection()
    conn.setConnectTimeout(20000)
    conn.setReadTimeout(60000)
    conn.setRequestProperty("User-Agent", "jsinv/" + core.__version__)
    code = conn.getResponseCode()
    if code != 200:
        raise IOError("HTTP %d from %s" % (code, url))
    total = conn.getContentLengthLong()
    part = partial_path(dest)
    stream, out = conn.getInputStream(), FileOutputStream(part)
    buf, got, step = jarray.zeros(65536, "b"), 0, -1
    try:
        while True:
            n = stream.read(buf)
            if n < 0:
                break
            out.write(buf, 0, n)
            got += n
            if stopped is not None and stopped():
                raise IOError("extension unloaded")
            if progress is not None:
                now = int(got * 20 // total) if total > 0 else got // 10000000
                if now != step:
                    step = now
                    progress(got, total)
    finally:
        stream.close()
        out.close()
    if total > 0 and got != total:
        raise IOError("download cut short (%d of %d bytes)" % (got, total))
    return part


def partial_path(dest):
    root, ext = os.path.splitext(dest)
    return root + ".download" + ext


def replace_file(src, dest):
    from java.nio.file import Files, Paths, StandardCopyOption
    Files.move(Paths.get(src), Paths.get(dest), [StandardCopyOption.REPLACE_EXISTING])


SYNC_HOSTS = ("127.0.0.1", "localhost")


def new_sync_token():
    return binascii.hexlify(os.urandom(18)).decode("ascii")


def _same(a, b):
    a, b = str(a or ""), str(b or "")
    try:
        return hmac.compare_digest(a, b)
    except AttributeError:   # very old 2.7 builds
        return len(a) == len(b) and sum(ord(x) ^ ord(y) for x, y in zip(a, b)) == 0


class _SyncHTTP(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SyncServer(object):
    """GET /v1/findings with header X-Jsinv-Token -> {"rows": [...]} (core.rows_to_json)."""

    def __init__(self, token, payload, port=SYNC_PORT):
        self.token, self.payload, self.port = token, payload, port
        self.httpd = None

    def pairing_code(self):
        return "http://127.0.0.1:%d#%s" % (self.port, self.token)

    def start(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                # Host check defeats DNS rebinding: a hostile name resolved to
                # 127.0.0.1 still arrives with its own Host header.
                host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
                if host not in SYNC_HOSTS:
                    return self._send(403, {"error": "bad host"})
                if not _same(self.headers.get("X-Jsinv-Token"), server.token):
                    return self._send(401, {"error": "bad token"})
                if self.path.split("?")[0] != "/v1/findings":
                    return self._send(404, {"error": "not found"})
                try:
                    return self._send(200, server.payload())
                except Exception as exc:
                    return self._send(500, {"error": str(exc)})

            def do_POST(self):
                self._send(405, {"error": "read-only"})

            do_PUT = do_DELETE = do_OPTIONS = do_POST

        self.httpd = _SyncHTTP(("127.0.0.1", self.port), Handler)
        t = threading.Thread(target=self.httpd.serve_forever)
        t.setDaemon(True)
        t.start()
        return self

    def stop(self):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None


if BURP:

    COLS = ["Component", "Version", "Severity", "CVEs", "Conf", "Hits",
            "Detected via", "Found by", "Location"]

    class InventoryModel(AbstractTableModel):
        def __init__(self):
            self.rows = []
            self.view = []
            self.filter_text = ""
            # "In-scope only": url -> bool, or None for everything. A view filter:
            # rows outside scope are hidden, never deleted, and return when it is off.
            self.scope = None

        def in_scope(self, r, cache):
            if self.scope is None:
                return True
            for loc in r["locations"]:
                url = (loc.get("file") or "").split(" -> ")[0].strip()
                if url not in cache:
                    cache[url] = self.scope(url)
                if cache[url]:
                    return True
            return False

        def scoped_rows(self):
            """Rows that pass the scope filter: what exports, issues and sync use."""
            cache = {}
            return [r for r in self.rows if self.in_scope(r, cache)]

        def getRowCount(self):
            return len(self.view)

        def getColumnCount(self):
            return len(COLS)

        def getColumnName(self, i):
            return COLS[i]

        def getColumnClass(self, col):
            from java.lang import Integer, String
            return Integer if col == 5 else String

        def getValueAt(self, row, col):
            try:
                r = self.rows[self.view[row]]
            except Exception:
                return ""
            if col == 0:
                return r["component"]
            if col == 1:
                return r["version"] or "-"
            if col == 2:
                if not r["vulns"]:
                    return "-"
                top = core.severity_label(core.max_severity(r["vulns"]))
                n = len(r["vulns"])
                return "%s (%d)" % (top, n) if n > 1 else top
            if col == 3:
                # Most severe first (newest first within a tier): the cell shows
                # the first one as a chip, like the browser panel.
                best = {}
                for v in r["vulns"]:
                    if v["cve"]:
                        rank = core.severity_rank(v["severity"])
                        best[v["cve"]] = min(rank, best.get(v["cve"], rank))
                cves = sorted(best, reverse=True)
                cves.sort(key=lambda c: best[c])
                return ", ".join(cves)
            if col == 4:
                return r["confidence"]
            if col == 5:
                return len(r["locations"])
            if col == 6:
                return ", ".join(sorted(r["methods"]))
            if col == 7:
                return ", ".join(sorted(r.get("origins") or ["passive"]))
            return core.short_location(r["locations"][0], True)

        def set_filter(self, text):
            self.filter_text = (text or "").lower()
            self.reindex()

        def reindex(self):
            self.view = []
            cache = {}
            for i, r in enumerate(self.rows):
                if not self.in_scope(r, cache):
                    continue
                if not self.filter_text:
                    self.view.append(i)
                    continue
                hay = u" ".join([r["component"], r["version"] or u""] + list(r["methods"]) +
                                [u"%s %s" % (v.get("cve") or u"", v.get("id") or u"")
                                 for v in r["vulns"]] +
                                [loc["file"] for loc in r["locations"]]).lower()
                if self.filter_text in hay:
                    self.view.append(i)
            self.fireTableDataChanged()

        def detail(self, view_row):
            r = self.rows[self.view[view_row]]
            out = ["%s %s" % (r["component"], r["version"] or "(no version string in the build)"),
                   "confidence  : %s" % r["confidence"],
                   "detected via: %s" % ", ".join(sorted(r["methods"])),
                   "found by    : %s" % ", ".join(sorted(r.get("origins") or ["passive"])),
                   "", "Locations (%d):" % len(r["locations"])]
            for loc in r["locations"][:30]:
                out.append("  %s  [%s]" % (core.short_location(loc, True), loc["method"]))
                if loc["evidence"]:
                    out.append("      %s" % loc["evidence"])
            if r["vulns"]:
                out.append("")
                out.append("Known vulnerabilities (max severity: %s):"
                           % core.severity_label(core.max_severity(r["vulns"])))
                for v in r["vulns"]:
                    out.append("  [%-8s] %s%s" % (
                        core.severity_label(v["severity"]), v["cve"] or v.get("id") or "no CVE",
                        ("   via %s" % v["source"]) if v.get("source") else ""))
                    if v["summary"]:
                        out.append("      %s" % v["summary"])
                    if v["below"]:
                        out.append("      fixed in: %s" % v["below"])
            return "\n".join(out)

    class SeverityComparator(Comparator):
        """Critical > High > Medium > Low > none. Alphabetical sorting would put
        Critical, High, Low, Medium - which is actively misleading in a report."""

        def compare(self, a, b):
            ra = core.severity_rank(str(a).split(" (")[0])
            rb = core.severity_rank(str(b).split(" (")[0])
            return (ra > rb) - (ra < rb)

    # ------------------------------------------------------------ look
    # Colours follow whatever theme Burp is in (light or dark) instead of being
    # hard-coded, and every severity keeps its word so colour is never the only cue.
    def _ui_color(key, fallback):
        c = UIManager.getColor(key)
        return c if c is not None else fallback

    def _is_dark():
        bg = _ui_color("Panel.background", Color.WHITE)
        return (bg.getRed() * 299 + bg.getGreen() * 587 + bg.getBlue() * 114) / 1000 < 128

    def _mix(a, b, t):
        """a blended toward b by t (0..1)."""
        return Color(int(a.getRed() + (b.getRed() - a.getRed()) * t),
                     int(a.getGreen() + (b.getGreen() - a.getGreen()) * t),
                     int(a.getBlue() + (b.getBlue() - a.getBlue()) * t))

    SEV_COLORS_DARK = {"info": Color(0x9fb0c3), "critical": Color(0xff5c7a), "high": Color(0xff9d4d),
                       "medium": Color(0xf2d367), "low": Color(0x7fc4d6),
                       "clean": Color(0x5fd49a)}
    SEV_COLORS_LIGHT = {"info": Color(0x52606f), "critical": Color(0xc2183c), "high": Color(0xb25a00),
                        "medium": Color(0x8a6d00), "low": Color(0x27697c),
                        "clean": Color(0x1a7a4d)}

    def sev_color(key):
        return (SEV_COLORS_DARK if _is_dark() else SEV_COLORS_LIGHT).get(key)

    def muted_color():
        fg = _ui_color("Label.foreground", Color.BLACK)
        bg = _ui_color("Panel.background", Color.WHITE)
        return _mix(fg, bg, 0.45)

    def line_color():
        fg = _ui_color("Label.foreground", Color.BLACK)
        bg = _ui_color("Panel.background", Color.WHITE)
        return _mix(bg, fg, 0.14)

    def mono_font(size=12):
        for name in ("JetBrains Mono", "Cascadia Mono", "Consolas", "Menlo"):
            f = Font(name, Font.PLAIN, size)
            if f.getFamily() == name:
                return f
        return Font("Monospaced", Font.PLAIN, size)

    def section_label(text):
        lbl = JLabel(text.upper())
        lbl.setFont(lbl.getFont().deriveFont(Font.BOLD, 10.5))
        lbl.setForeground(muted_color())
        lbl.setBorder(BorderFactory.createEmptyBorder(0, 2, 0, 8))
        return lbl

    def vsep():
        sep = JSeparator(SwingConstants.VERTICAL)
        sep.setMaximumSize(Dimension(12, 22))
        sep.setPreferredSize(Dimension(12, 22))
        return sep

    def menu_button(text, items):
        """A toolbar button that opens a small menu. items: (label, handler) or None."""
        btn = JButton(text + u"  ▾")
        menu = JPopupMenu()
        for it in items:
            if it is None:
                menu.addSeparator()
            elif isinstance(it, JMenuItem):
                menu.add(it)
            else:
                menu.add(JMenuItem(it[0], actionPerformed=it[1]))
        btn.addActionListener(lambda e: menu.show(btn, 0, btn.getHeight()))
        return btn

    def _alpha(c, a):
        return Color(c.getRed(), c.getGreen(), c.getBlue(), a)

    def _aa(g):
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                           RenderingHints.VALUE_ANTIALIAS_ON)
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                           RenderingHints.VALUE_TEXT_ANTIALIAS_ON)

    def _cap_height(fm):
        f = fm.getFont()
        return f.createGlyphVector(fm.getFontRenderContext(), "H").getVisualBounds().getHeight()

    def _cap_pad(comp, font):
        """(top, bottom) padding that centres capital letters, not the font's
        ascent box: monospace fonts otherwise sit visibly higher in a row."""
        fm = comp.getFontMetrics(font)
        shift = int(round(_cap_height(fm) - (fm.getAscent() - fm.getDescent())))
        return (shift, 0) if shift > 0 else (0, -shift)

    def _chip(g, x, h, text, font, fg, fill=None, edge=None, dashed=False, dot=None):
        """A rounded chip, vertically centred in a row h high; returns its width."""
        fm = g.getFontMetrics(font)
        pad = 8 if dot is None else 9
        inner = fm.stringWidth(text) + (dot is not None and 13 or 0)
        w, ch = inner + pad * 2, min(h - 6, fm.getHeight() + 6)
        y = (h - ch) // 2
        if fill is not None:
            arc = ch if dot is not None else 8
            g.setColor(fill)
            g.fillRoundRect(x, y, w, ch, arc, arc)
        if edge is not None:
            g2 = g.create()
            if dashed:
                g2.setStroke(BasicStroke(1.0, BasicStroke.CAP_BUTT, BasicStroke.JOIN_ROUND,
                                         10.0, [3.0, 3.0], 0.0))
            g2.setColor(edge)
            g2.drawRoundRect(x, y, w - 1, ch - 1, 8, 8)
            g2.dispose()
        tx = x + pad
        if dot is not None:
            g.setColor(dot)
            g.fillOval(tx, y + (ch - 7) // 2, 7, 7)
            tx += 13
        g.setFont(font)
        g.setColor(fg)
        g.drawString(text, tx, y + int(round((ch + _cap_height(fm)) / 2.0)))
        return w

    class SeverityRenderer(DefaultTableCellRenderer):
        """A tinted pill with a dot and the word, like the browser panel; '-' rows
        stay quiet. Painted, not HTML: Burp renders JLabel HTML as literal text."""

        def getTableCellRendererComponent(self, table, value, sel, focus, row, col):
            DefaultTableCellRenderer.getTableCellRendererComponent(
                self, table, value, sel, focus, row, col)
            text = str(value or "-")
            self.word = text.split(" (")[0]
            self.color = sev_color(self.word.lower())
            self.bold = table.getFont().deriveFont(Font.BOLD)
            self.setIcon(None)
            self.setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 6))
            if self.color is None:
                self.setText(u"—")
                if not sel:
                    self.setForeground(muted_color())
                self.setToolTipText(None)
            else:
                self.setText("")
                n = text[len(self.word):].strip(" ()")
                self.setToolTipText("%s - %s advisories" % (self.word, n) if n else self.word)
            return self

        def paintComponent(self, g):
            g = g.create()
            g.setColor(self.getBackground())
            g.fillRect(0, 0, self.getWidth(), self.getHeight())
            _aa(g)
            if self.color is None:
                fm = g.getFontMetrics(self.getFont())
                g.setFont(self.getFont())
                g.setColor(self.getForeground())
                g.drawString(self.getText(), 12,
                             int(round((self.getHeight() + _cap_height(fm)) / 2.0)))
            else:
                _chip(g, 8, self.getHeight(), self.word, self.bold, self.color,
                      fill=_alpha(self.color, 56), dot=self.color)
            g.dispose()

    class CveRenderer(DefaultTableCellRenderer):
        """Most severe CVE as an outlined chip plus a dashed '+N' chip, as in the
        browser panel; the whole list is in the tooltip."""

        def getTableCellRendererComponent(self, table, value, sel, focus, row, col):
            DefaultTableCellRenderer.getTableCellRendererComponent(
                self, table, value, sel, focus, row, col)
            self.cves = [c for c in str(value or "").split(", ") if c]
            self.sel = sel
            self.setText("")
            self.setToolTipText(", ".join(self.cves) if len(self.cves) > 1 else None)
            return self

        def paintComponent(self, g):
            g = g.create()
            g.setColor(self.getBackground())
            g.fillRect(0, 0, self.getWidth(), self.getHeight())
            if self.cves:
                _aa(g)
                fg = _ui_color("Label.foreground", Color.BLACK)
                bg = _ui_color("Panel.background", Color.WHITE)
                edge = _mix(bg, fg, 0.30)
                main, extra = _mix(fg, bg, 0.12), muted_color()
                if self.sel:   # on the selection colour, follow its foreground
                    main = extra = self.getForeground()
                    edge = _alpha(main, 120)
                h = self.getHeight()
                x = 8 + _chip(g, 8, h, self.cves[0], mono_font(12), main, edge=edge) + 5
                if len(self.cves) > 1:
                    _chip(g, x, h, "+%d" % (len(self.cves) - 1), mono_font(12),
                          extra, edge=edge, dashed=True)
            g.dispose()

    class CellRenderer(DefaultTableCellRenderer):
        """Padding everywhere; monospace where alignment is the task; muted extras."""

        def __init__(self, mono=False, muted=False, right=False):
            DefaultTableCellRenderer.__init__(self)
            self.mono, self.muted = mono, muted
            if right:
                self.setHorizontalAlignment(SwingConstants.RIGHT)
            # Cells hold page-chosen text: rendered as HTML, an <img> in it is fetched outside Burp.
            self.putClientProperty("html.disable", True)

        def getTableCellRendererComponent(self, table, value, sel, focus, row, col):
            DefaultTableCellRenderer.getTableCellRendererComponent(
                self, table, value, sel, focus, row, col)
            font = mono_font(12) if self.mono else table.getFont()
            top, bottom = _cap_pad(self, font)
            self.setBorder(BorderFactory.createEmptyBorder(top, 8, bottom, 10))
            self.setFont(font)
            text = u"%s" % value if value is not None else u""
            if not sel and (self.muted or text in ("-", "")):
                self.setForeground(muted_color())
            # tooltips render HTML too
            self.setToolTipText(text if len(text) > 30 and not BasicHTML.isHTMLString(text)
                                else None)
            return self

    class TriageBar(JPanel):
        """Proportional severity strip - the same verdict the browser popup shows."""

        ORDER = ("critical", "high", "medium", "low", "info", "clean")

        def __init__(self):
            JPanel.__init__(self)
            self.counts = {}
            self.setOpaque(False)
            self.setPreferredSize(Dimension(320, 6))
            self.setMaximumSize(Dimension(10000, 6))

        def set_counts(self, counts):
            self.counts = counts
            self.repaint()

        def paintComponent(self, g):
            g = g.create()
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                               RenderingHints.VALUE_ANTIALIAS_ON)
            w, h = self.getWidth(), self.getHeight()
            total = sum(self.counts.values())
            if not total:
                g.setColor(line_color())
                g.fillRoundRect(0, 0, w, h, h, h)
                g.dispose()
                return
            keys = [k for k in self.ORDER if self.counts.get(k)]
            gap = 2
            avail = w - gap * (len(keys) - 1)
            x = 0
            for i, k in enumerate(keys):
                seg = avail - x + gap * i if i == len(keys) - 1 else \
                    max(4, int(round(avail * self.counts[k] / float(total))))
                c = sev_color(k)
                if k == "clean":
                    c = _mix(c, _ui_color("Panel.background", Color.WHITE), 0.55)
                g.setColor(c)
                g.fillRoundRect(x, 0, seg, h, h, h)
                x += seg + gap
            g.dispose()

    class SevCard(JPanel):
        """One severity count as a tinted card with an accent edge, big number and
        word, like the browser panel's summary cards."""

        def __init__(self, key, word):
            JPanel.__init__(self)
            self.key, self.word, self.count = key, word, 0
            self.setOpaque(False)
            self.setToolTipText(word)

        def set_count(self, n):
            self.count = n
            self.repaint()

        def _fonts(self):
            base = UIManager.getFont("Label.font") or Font("Dialog", Font.PLAIN, 13)
            return base.deriveFont(Font.BOLD, base.getSize2D() + 7), base

        def getPreferredSize(self):
            big, small = self._fonts()
            fmb, fms = self.getFontMetrics(big), self.getFontMetrics(small)
            w = max(fmb.stringWidth(str(self.count)), fms.stringWidth(self.word))
            return Dimension(max(96, w + 30), fmb.getHeight() + fms.getHeight() + 8)

        def getMaximumSize(self):
            return self.getPreferredSize()

        def paintComponent(self, g):
            g = g.create()
            _aa(g)
            w, h = self.getWidth(), self.getHeight()
            c = sev_color(self.key)
            g.setColor(_alpha(c, 40))
            g.fillRoundRect(0, 0, w - 1, h - 1, 10, 10)
            g.setColor(_alpha(c, 90))
            g.drawRoundRect(0, 0, w - 1, h - 1, 10, 10)
            g.setColor(c)
            g.fillRoundRect(0, 0, 4, h, 4, 4)
            big, small = self._fonts()
            fmb, fms = g.getFontMetrics(big), g.getFontMetrics(small)
            g.setFont(big)
            g.drawString(str(self.count), 14, 3 + fmb.getAscent())
            g.setFont(small)
            g.setColor(_ui_color("Label.foreground", Color.BLACK))
            g.drawString(self.word, 14, 3 + fmb.getHeight() + fms.getAscent() - 1)
            g.dispose()

    class FilterListener(DocumentListener):
        def __init__(self, cb):
            self.cb = cb

        def insertUpdate(self, e):
            self.cb()

        def removeUpdate(self, e):
            self.cb()

        def changedUpdate(self, e):
            self.cb()

    class ComponentIssue(IScanIssue):
        def __init__(self, svc, url, rr, row):
            self._svc, self._url, self._rr, self._r = svc, url, rr, row

        def getUrl(self):
            return self._url

        def getIssueName(self):
            return "Vulnerable JavaScript library: %s %s [%s]" % (
                self._r["component"], self._r["version"],
                core.severity_label(core.max_severity(self._r["vulns"])))

        def getIssueType(self):
            return 0x08000000

        def getSeverity(self):
            # Burp has no Critical tier, so Critical maps to High
            top = core.max_severity(self._r["vulns"])
            return {"critical": "High", "high": "High", "medium": "Medium",
                    "low": "Low", "info": "Information"}.get(top, "Low")

        def getConfidence(self):
            return "Firm" if self._r["confidence"] == "high" else "Tentative"

        def getIssueBackground(self):
            return ("A client-side library with publicly known vulnerabilities is loaded by "
                    "the application. Version identification is based on content signatures, "
                    "license banners, embedded package metadata, runtime version registries "
                    "or sourcemap contents.")

        def getRemediationBackground(self):
            return ("Upgrade the component to a fixed release. Where the project is "
                    "unmaintained and no fixed release exists, plan replacement.")

        def getIssueDetail(self):
            r = self._r
            p = ["Detected <b>%s %s</b> (confidence: %s, detected via: %s).</p><p>"
                 % (h(r["component"]), h(r["version"]), h(r["confidence"]),
                    h(", ".join(sorted(r["methods"]))))]
            p.append("<ul>")
            for v in r["vulns"]:
                p.append("<li><b>%s</b> %s &ndash; %s%s%s</li>" % (
                    h(core.severity_label(v["severity"])),
                    h(v["cve"] or v.get("id") or "no CVE"), h(v["summary"] or ""),
                    (" (fixed in %s)" % h(v["below"])) if v["below"] else "",
                    (" [source: %s]" % h(v["source"])) if v.get("source") else ""))
            p.append("</ul><p>Evidence:</p><ul>")
            for loc in r["locations"][:5]:
                p.append("<li><code>%s</code> &ndash; %s</li>"
                         % (h(core.short_location(loc, True)), h(loc["method"])))
            p.append("</ul>")
            return "".join(p)

        def getRemediationDetail(self):
            fixes = sorted(set(v["below"] for v in self._r["vulns"] if v["below"]),
                           key=core.ver_key)
            if fixes:
                return "Upgrade %s to %s or later." % (h(self._r["component"]), h(fixes[-1]))
            return "No fixed version is published; consider replacing this component."

        def getHttpMessages(self):
            return [self._rr] if self._rr else []

        def getHttpService(self):
            return self._svc

    class InventoryIssue(IScanIssue):
        def __init__(self, svc, url, rr, rows):
            self._svc, self._url, self._rr, self._rows = svc, url, rr, rows

        def getUrl(self):
            return self._url

        def getIssueName(self):
            return "Client-side component inventory"

        def getIssueType(self):
            return 0x08000001

        def getSeverity(self):
            return "Information"

        def getConfidence(self):
            return "Certain"

        def getIssueBackground(self):
            return ("Inventory of JavaScript libraries and frameworks identified in "
                    "responses from this host, with the evidence used for each.")

        def getRemediationBackground(self):
            return ("Maintain an inventory of third-party client-side components and track "
                    "it against published advisories.")

        def getIssueDetail(self):
            p = ["<p>%d components identified.</p>" % len(self._rows),
                 "<table><tr><th>Component</th><th>Version</th><th>Confidence</th>"
                 "<th>Detected via</th><th>Location</th></tr>"]
            for r in self._rows:
                p.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                    h(r["component"]), h(r["version"] or "-"), h(r["confidence"]),
                    h(", ".join(sorted(r["methods"]))),
                    h(core.short_location(r["locations"][0], True))))
            p.append("</table>")
            return "".join(p)

        def getRemediationDetail(self):
            return None

        def getHttpMessages(self):
            return [self._rr] if self._rr else []

        def getHttpService(self):
            return self._svc

    class BurpExtender(IBurpExtender, IHttpListener, ITab, IContextMenuFactory,
                       IExtensionStateListener):

        EXT_NAME = "Vulnerable JS Library Scanner"
        INTERESTING = (".js", ".mjs", ".cjs", ".map", ".css", ".json", ".html", ".htm")
        SKIP = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
                ".ttf", ".eot", ".mp4", ".webm", ".pdf", ".zip")
        MAX_REDIRECTS = 10

        # ------------------------------------------------------------ setup
        def registerExtenderCallbacks(self, callbacks):
            self._cb = callbacks
            self._helpers = callbacks.getHelpers()
            callbacks.setExtensionName(self.EXT_NAME)
            self._stdout = callbacks.getStdout()

            self.retire = None            # kept for the auto-load message
            self.vulndb = core.VulnStore()
            self.model = InventoryModel()
            self.index = {}
            self.seen_urls = set()
            self.issued = set()
            self.lock = threading.Lock()
            self.issue_lock = threading.Lock()   # guards self.issued only
            # Bounded: an import of a big proxy history waits for the worker instead of
            # holding every body in memory at once.
            self.queue = Queue(maxsize=200)
            self.stop_flag = threading.Event()
            self.active_running = False
            self.active_done = 0
            self.active_found = 0
            self.session_headers = {}
            self.redirects = []
            self.oversized = 0            # files cut short by the scan limit
            self.dropped = 0              # responses pushed out of a full queue
            self.unloaded = False

            self.sync = None
            self.db_job = None            # "Downloading OSV 40%" while an update runs
            self.gen = 0                  # bumped by Clear: older in-flight work is dropped
            self.unsafe_skipped = set()   # logout/destructive links the active scan skipped
            self.map_scope_hint = False   # said once that .map fetching needs scope
            self._export_dir = None
            self._build_ui()
            # Off Burp's thread: the OSV archive takes seconds to read, and an empty
            # install downloads both databases from here.
            loader = threading.Thread(target=self._autoload_dbs, name="jsinv-db-load")
            loader.setDaemon(True)
            loader.start()
            callbacks.registerHttpListener(self)
            callbacks.registerContextMenuFactory(self)
            callbacks.registerExtensionStateListener(self)
            if callbacks.loadExtensionSetting("sync_on") == "1":
                self._sync_set(True)
            callbacks.addSuiteTab(self)

            worker = threading.Thread(target=self._passive_worker)
            worker.setDaemon(True)
            worker.start()

            self.log("[*] %s loaded (core %s, %d signatures, %d markers)"
                     % (self.EXT_NAME, core.__version__, len(core.SIG_COMPILED),
                        len(core.MARKER_COMPILED)))
            self.log("    Passive fingerprinting is ON for all proxied traffic.")
            self.log("    Import > Proxy history analyses what Burp already captured.")
            self.log("    'Active Scan' re-walks a host with your live session and hunts")
            self.log("    manifests, service workers, sourcemaps and lazy chunks (GET only).")
            self.log("    Tools > Self-test proves this extension detects exactly what the CLI does.")

        def _autoload_dbs(self):
            """Load what is on disk - ~/.jsinv first (what Update downloads), then
            beside this script, the working folder and home - then download
            whichever of retire.js and OSV is still missing."""
            dirs = []
            for d in (db_dir(), _HERE, os.getcwd(), os.path.expanduser("~")):
                if d and d not in dirs and os.path.isdir(d):
                    dirs.append(d)

            def first(names, folders_too):
                for d in dirs:
                    for n in names:
                        p = os.path.join(d, n)
                        if os.path.isfile(p) or (folders_too and os.path.isdir(p)):
                            return p
                        if folders_too and os.path.isfile(p + ".zip"):
                            return p + ".zip"
                return None

            for kind, names, folders_too in (("retire", RETIRE_NAMES, False),
                                             ("osv", OSV_NAMES, True),
                                             ("snyk", SNYK_NAMES, False)):
                path = first(names, folders_too)
                if path:
                    self._load_db(kind, path, "auto-loaded")
            if len(self.model.rows):
                self._rescore_all("databases")
            missing = [k for k, _l, _u, _f in DB_SOURCES if k not in self.vulndb.labels()]
            names = " or ".join(l for k, l, _u, _f in DB_SOURCES if k in missing)
            if missing and self.cb_auto_db.isSelected():
                self.log("[*] no %s database yet: downloading it now (Databases > "
                         "Update databases does this any time)" % names)
                self._update_dbs(missing, only_missing=True)
            elif missing:
                self.log("[*] no %s database: automatic download is off. Databases > "
                         "Update databases fetches it, or Load... takes a file." % names)
            self._set_status()

        def _load_db(self, kind, path, how="loaded"):
            """Load one database file and swap it in for any older copy. Returns its
            record count, or 0 (logged) if it is unreadable or empty."""
            try:
                start = time.time()
                if kind == "retire":
                    db = core.RetireDB(path)
                    count = len(db.data)
                elif kind == "osv":
                    db = OsvDB(path)
                    count = db.count
                else:
                    db = core.SnykDB(path)
                    count = db.count
                if not count:
                    self.log("[!] %s: no usable records in %s" % (kind, path))
                    return 0
                if kind == "retire":
                    self.retire = db
                self.vulndb.replace(kind, db)
                self.log("[*] %s %s: %s (%d records, %.1fs)" % (
                    {"retire": "retire.js DB", "osv": "OSV data", "snyk": "Snyk data"}[kind],
                    how, path, count, time.time() - start))
                return count
            except (Exception, Throwable) as exc:
                # Throwable: Java's OutOfMemoryError is not a Python Exception
                self.log("[!] %s load failed (%s): %s" % (kind, path, exc))
                return 0

        def on_update_dbs(self, event):
            self.tabs.setSelectedIndex(1)
            self._update_dbs([k for k, _l, _u, _f in DB_SOURCES])

        def _update_dbs(self, kinds, only_missing=False):
            if self.db_job is not None:
                self.log("[*] a database update is already running")
                return
            self.db_job = u"Updating databases"
            self._set_status()
            t = threading.Thread(target=self._update_dbs_run, args=(kinds, only_missing),
                                 name="jsinv-db-update")
            t.setDaemon(True)
            t.start()

        def _update_dbs_run(self, kinds, only_missing=False):
            """Download, check the new copy loads, then keep it in ~/.jsinv. A
            failed download or an unreadable file leaves the current copy in use.
            only_missing (the automatic first download) never replaces a database
            loaded by hand while it ran."""
            done = []
            try:
                folder = db_dir()
                if not os.path.isdir(folder):
                    os.makedirs(folder)
                for kind, label, url, fname in DB_SOURCES:
                    if kind not in kinds:
                        continue
                    dest = os.path.join(folder, fname)

                    def progress(got, total, label=label):
                        self.db_job = (u"Downloading %s %d%%" % (label, got * 100 // total)
                                       if total > 0 else
                                       u"Downloading %s %d MB" % (label, got // 1000000))
                        self._set_status()

                    try:
                        self.log("[*] %s: downloading %s" % (label, url))
                        part = download_file(url, dest, progress, lambda: self.unloaded)
                        if only_missing and kind in self.vulndb.labels():
                            os.remove(part)
                            self.log("[*] %s: loaded by hand meanwhile, keeping that"
                                     % label)
                            continue
                        self.db_job = u"Loading %s" % label
                        self._set_status()
                        if kind == "osv":
                            # Over 230,000 records: free the old copy first rather
                            # than hold two in Burp's memory at once.
                            self.vulndb.replace(kind, None)
                        if not self._load_db(kind, part, "downloaded"):
                            os.remove(part)
                            if kind not in self.vulndb.labels() and os.path.isfile(dest):
                                self._load_db(kind, dest, "kept (previous copy)")
                            continue
                        replace_file(part, dest)
                        self.log("[*] %s saved to %s" % (label, dest))
                        done.append(label)
                    except (Exception, Throwable) as exc:
                        self.log("[!] %s update failed: %s. Offline? Download %s by "
                                 "hand and use Databases > Load." % (label, exc, url))
                        try:
                            if os.path.isfile(partial_path(dest)):
                                os.remove(partial_path(dest))
                        except Exception:
                            pass
            finally:
                self.db_job = None
                if done:
                    self._rescore_all(" + ".join(done))
                self._set_status()

        def log(self, msg):
            line = "%s  %s" % (time.strftime("%H:%M:%S"), msg)
            try:
                self._stdout.write((line + "\n").encode("utf-8"))
                self._stdout.flush()
            except Exception:
                pass
            try:
                SwingUtilities.invokeLater(lambda: self._append_log(line))
            except Exception:
                pass

        def _append_log(self, line):
            try:
                self.logpane.append(line + "\n")
                self.logpane.setCaretPosition(self.logpane.getDocument().getLength())
            except Exception:
                pass

        # ------------------------------------------------------------ UI
        def _build_ui(self):
            self.panel = JPanel(BorderLayout())
            controls = JPanel()
            controls.setLayout(BoxLayout(controls, BoxLayout.Y_AXIS))

            def row(top, bottom, line=True):
                p = JPanel()
                p.setLayout(BoxLayout(p, BoxLayout.X_AXIS))
                pad = BorderFactory.createEmptyBorder(top, 12, bottom, 12)
                p.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 1, 0, line_color()), pad)
                    if line else pad)
                p.setAlignmentX(0.0)
                return p

            def field(text, cols, width):
                f = JTextField(text, cols)
                f.setMaximumSize(Dimension(width, 28))
                f.setHorizontalAlignment(SwingConstants.RIGHT)
                f.setFont(mono_font(12))
                return f

            def small(text):
                lbl = JLabel(text)
                lbl.setForeground(muted_color())
                lbl.setBorder(BorderFactory.createEmptyBorder(0, 10, 0, 4))
                return lbl

            # -- header: what this is, what it is doing, how bad it looks
            head = row(12, 10)
            titles = JPanel()
            titles.setLayout(BoxLayout(titles, BoxLayout.Y_AXIS))
            titles.setOpaque(False)
            title = JLabel("Vulnerable JS Library Scanner")
            title.setFont(title.getFont().deriveFont(Font.BOLD, title.getFont().getSize2D() + 3))
            self.status = JLabel("idle - 0 components / 0 responses")
            self.status.setForeground(muted_color())
            titles.add(title)
            titles.add(Box.createVerticalStrut(2))
            titles.add(self.status)
            head.add(titles)
            head.add(Box.createHorizontalGlue())

            summary = JPanel()
            summary.setLayout(BoxLayout(summary, BoxLayout.Y_AXIS))
            summary.setOpaque(False)
            legend = JPanel(FlowLayout(FlowLayout.RIGHT, 8, 0))
            legend.setOpaque(False)
            self.sev_cards = {}
            for key, word in (("critical", "Critical"), ("high", "High"),
                              ("medium", "Medium"), ("low", "Low"), ("info", "Info"),
                              ("clean", "No known issue")):
                # Painted cards, not HTML: Burp renders JLabel HTML as literal text.
                card = SevCard(key, word)
                self.sev_cards[key] = card
                legend.add(card)
            self.triage = TriageBar()
            self.triage.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0))
            summary.add(legend)
            summary.add(Box.createVerticalStrut(8))
            summary.add(self.triage)
            summary.setMaximumSize(Dimension(720, 80))
            head.add(summary)
            controls.add(head)

            # -- toolbar: capture switches, then everything that loads or leaves
            r1 = row(8, 8)
            self.cb_passive = JCheckBox("Passive", True)
            # Default OFF on purpose: with it ON and Burp's Target>Scope empty,
            # isInScope() is false for everything and imports silently discard
            # the entire history. That looked like "the button does nothing".
            self.cb_scope = JCheckBox("In-scope only", False,
                                      actionPerformed=lambda e: self._apply_scope())
            self.cb_maps = JCheckBox("Fetch .map", True)
            self.cb_issues = JCheckBox("Auto-raise issues", True)
            self.cb_debug = JCheckBoxMenuItem("Debug log", False)
            self.cb_sync = JCheckBoxMenuItem(
                "Browser sync", False,
                actionPerformed=lambda e: self._sync_set(self.cb_sync.isSelected()))
            r1.add(section_label("Capture"))
            for c in (self.cb_passive, self.cb_scope, self.cb_maps, self.cb_issues):
                r1.add(c)
            r1.add(vsep())
            r1.add(menu_button("Import", [
                ("Proxy history", lambda e: self._import(True)),
                ("Site map", lambda e: self._import(False))]))
            r1.add(Box.createHorizontalStrut(6))
            self.cb_auto_db = JCheckBoxMenuItem(
                "Download missing databases automatically",
                self._cb.loadExtensionSetting("auto_db") != "0",
                actionPerformed=lambda e: self._cb.saveExtensionSetting(
                    "auto_db", "1" if self.cb_auto_db.isSelected() else "0"))
            self.cb_unsafe = JCheckBoxMenuItem("Active scan follows logout/delete links", False)
            r1.add(menu_button("Databases", [
                ("Update databases (retire.js + OSV)", self.on_update_dbs),
                self.cb_auto_db,
                None,
                ("Load retire.js DB...", self.on_load_db),
                ("Load OSV...", self.on_load_osv),
                ("Load Snyk JSON...", self.on_load_snyk)]))
            r1.add(Box.createHorizontalStrut(6))
            r1.add(menu_button("Export", [
                ("Send to Burp Issues", self.on_push_issues),
                None,
                ("CSV...", self.on_export_csv),
                ("Markdown...", self.on_export_md),
                ("SBOM (CycloneDX)...", self.on_export_sbom)]))
            r1.add(Box.createHorizontalStrut(6))
            r1.add(menu_button("Tools", [
                ("Self-test", lambda e: self._to_log(self.on_selftest, e)),
                ("Diagnostics", lambda e: self._to_log(self.on_diagnostics, e)),
                self.cb_debug,
                self.cb_unsafe,
                None,
                self.cb_sync,
                ("Copy browser pairing code", self.on_copy_pairing),
                None,
                ("Clear results", self.on_clear)]))
            r1.add(Box.createHorizontalGlue())
            r1.add(small("Filter"))
            self.filter_field = JTextField("", 18)
            self.filter_field.setMaximumSize(Dimension(260, 28))
            self.filter_field.putClientProperty("JTextField.placeholderText",
                                                "component, version, CVE, file")
            self.filter_field.getDocument().addDocumentListener(
                FilterListener(lambda: self.model.set_filter(self.filter_field.getText())))
            r1.add(self.filter_field)
            controls.add(r1)

            # -- active scan: its own row, because it is the one thing that sends traffic
            r2 = row(8, 8)
            r2.add(section_label("Active scan"))
            self.host_box = JComboBox()
            self.host_box.setEditable(True)
            self.host_box.setMaximumSize(Dimension(320, 28))
            self.host_box.setPreferredSize(Dimension(280, 28))
            r2.add(self.host_box)
            r2.add(Box.createHorizontalStrut(4))
            refresh = JButton(u"↻", actionPerformed=lambda e: self._refresh_hosts())
            refresh.setToolTipText("Refresh hosts from Proxy history")
            r2.add(refresh)
            r2.add(small("threads"))
            self.f_threads = field("8", 3, 46)
            r2.add(self.f_threads)
            r2.add(small("depth"))
            self.f_depth = field("4", 2, 40)
            r2.add(self.f_depth)
            r2.add(small("max req"))
            self.f_max = field("1500", 5, 64)
            r2.add(self.f_max)
            r2.add(Box.createHorizontalStrut(8))
            self.cb_manifests = JCheckBox("Manifests/SW", True)
            self.cb_chunks = JCheckBox("Guess chunks", False)
            r2.add(self.cb_manifests)
            r2.add(self.cb_chunks)
            r2.add(Box.createHorizontalGlue())
            self.btn_start = JButton(u"▶  Start active scan",
                                     actionPerformed=self.on_start_active)
            self.btn_start.setFont(self.btn_start.getFont().deriveFont(Font.BOLD))
            self.btn_start.putClientProperty("JButton.buttonType", "default")
            self.btn_stop = JButton(u"■  Stop", actionPerformed=self.on_stop_active)
            self.btn_stop.setEnabled(False)
            r2.add(self.btn_start)
            r2.add(Box.createHorizontalStrut(6))
            r2.add(self.btn_stop)
            controls.add(r2)

            # -- results
            self.table = JTable(self.model)
            self.table.setAutoCreateRowSorter(True)
            try:
                sorter = TableRowSorter(self.model)
                sorter.setComparator(2, SeverityComparator())
                sorter.setSortKeys([RowSorter.SortKey(2, SortOrder.ASCENDING)])
                self.table.setRowSorter(sorter)
            except Exception:
                pass
            self.table.setRowHeight(max(32, self.table.getFontMetrics(
                self.table.getFont()).getHeight() + 14))
            self.table.setShowVerticalLines(False)
            self.table.setShowHorizontalLines(True)
            self.table.setGridColor(line_color())
            self.table.setIntercellSpacing(Dimension(0, 1))
            self.table.setFillsViewportHeight(True)
            cm = self.table.getColumnModel()
            # Model order stays as COLS (exports and sorting key off it); the view
            # leads with severity, which is the primary key in a triage tool.
            widths = {0: 210, 1: 90, 2: 110, 3: 240, 4: 70, 5: 50, 6: 150, 7: 110, 8: 320}
            for i in range(len(COLS)):
                col = cm.getColumn(i)
                col.setPreferredWidth(widths.get(i, 100))
                if i == 2:
                    col.setCellRenderer(SeverityRenderer())
                elif i == 3:
                    col.setCellRenderer(CveRenderer())
                elif i in (1, 8):
                    col.setCellRenderer(CellRenderer(mono=True, muted=(i != 1)))
                elif i == 5:
                    col.setCellRenderer(CellRenderer(mono=True, muted=True, right=True))
                elif i == 0:
                    col.setCellRenderer(CellRenderer())
                else:
                    col.setCellRenderer(CellRenderer(muted=True))
            self.table.moveColumn(2, 0)
            self.table.getSelectionModel().addListSelectionListener(
                lambda e: self.on_select(e))

            self.detail = JTextArea()
            self.detail.setEditable(False)
            self.detail.setFont(mono_font(12))
            self.detail.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12))
            self.detail.setText("Select a component to see its evidence and advisories.")
            self.logpane = JTextArea()
            self.logpane.setEditable(False)
            self.logpane.setFont(mono_font(12))
            self.logpane.setBorder(BorderFactory.createEmptyBorder(10, 12, 10, 12))

            self.tabs = JTabbedPane()
            self.tabs.addTab("Evidence", JScrollPane(self.detail))
            self.tabs.addTab("Log", JScrollPane(self.logpane))

            table_scroll = JScrollPane(self.table)
            table_scroll.setBorder(BorderFactory.createEmptyBorder())
            split = JSplitPane(JSplitPane.VERTICAL_SPLIT, table_scroll, self.tabs)
            split.setResizeWeight(0.62)
            split.setBorder(BorderFactory.createEmptyBorder())
            self.panel.add(controls, BorderLayout.NORTH)
            self.panel.add(split, BorderLayout.CENTER)
            self._refresh_triage()
            self._refresh_hosts()

        # ------------------------------------------------------------ scope
        def _url_in_scope(self, url):
            try:
                return bool(self._cb.isInScope(URL(url)))
            except Exception:
                return False

        def _apply_scope(self):
            """Hide (not delete) findings outside Burp's Target > Scope, and show them again."""
            on = self.cb_scope.isSelected()
            self.model.scope = self._url_in_scope if on else None
            self._refresh_ui()
            if on:
                shown, total = len(self.model.scoped_rows()), len(self.model.rows)
                self.log("[*] In-scope only: showing %d of %d components; the other %d are "
                         "hidden, not deleted, and come back when you untick it"
                         % (shown, total, total - shown))
                if total and not shown:
                    self.log("[!] nothing collected is in Burp's Target > Scope. "
                             "Is the scope set?")
            else:
                self.log("[*] In-scope only off: showing all %d components"
                         % len(self.model.rows))

        # ------------------------------------------------------------ browser sync
        def _sync_payload(self):
            with self.lock:
                rows = core.rows_to_json(self.model.scoped_rows())
            return {"tool": "jsinv-burp", "core": core.__version__,
                    "generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "rows": rows,
                    "scope": self._burp_scope()}

        def _burp_scope(self):
            """Target > Scope as Burp exports it, for the browser's In-scope only."""
            try:
                cfg = json.loads(self._cb.saveConfigAsJson("target.scope"))
                return (cfg.get("target") or {}).get("scope")
            except Exception:
                return None

        def _sync_set(self, on):
            if self.sync is not None:
                self.sync.stop()
                self.sync = None
            if on:
                token = self._cb.loadExtensionSetting("sync_token") or new_sync_token()
                self._cb.saveExtensionSetting("sync_token", token)
                try:
                    self.sync = SyncServer(token, self._sync_payload).start()
                    self.log("[*] browser sync on: 127.0.0.1:%d (Tools > Copy browser "
                             "pairing code, paste it in the extension settings)" % SYNC_PORT)
                except Exception as exc:
                    self.log("[!] browser sync could not listen on 127.0.0.1:%d: %s"
                             % (SYNC_PORT, exc))
                    on = False
            else:
                self.log("[*] browser sync off")
            self._cb.saveExtensionSetting("sync_on", "1" if on else "0")
            self.cb_sync.setSelected(on)
            self._set_status()

        def on_copy_pairing(self, event):
            from java.awt import Toolkit
            from java.awt.datatransfer import StringSelection
            if self.sync is None:
                self._sync_set(True)
            if self.sync is not None:
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                    StringSelection(self.sync.pairing_code()), None)
                self.log("[*] pairing code copied to the clipboard")

        def extensionUnloaded(self):
            self.unloaded = True          # ends the analysis worker, imports and downloads
            self.stop_flag.set()
            # Without this a reloaded extension finds its own old port still bound.
            if self.sync is not None:
                self.sync.stop()

        def _to_log(self, handler, event):
            self.tabs.setSelectedIndex(1)
            handler(event)

        def _refresh_triage(self):
            # Info is its own bucket: a component with only Info advisories still has
            # advisories, so it is not "No known issue".
            counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "clean": 0}
            for r in self.model.scoped_rows():
                top = core.max_severity(r["vulns"]) if r["vulns"] else ""
                counts[top if top in counts else "clean"] += 1
            for key, card in self.sev_cards.items():
                card.setVisible(counts[key] > 0)
                card.set_count(counts[key])
            self.triage.set_counts(counts)
            self.sev_cards["clean"].getParent().revalidate()

        def getTabCaption(self):
            return "JS Components"

        def getUiComponent(self):
            return self.panel

        def on_select(self, event):
            try:
                row = self.table.getSelectedRow()
                if row >= 0:
                    text = self.model.detail(self.table.convertRowIndexToModel(row))
                    if text != self.detail.getText():   # unchanged: keep the scroll
                        self.detail.setText(text)
                        self.detail.setCaretPosition(0)
            except Exception:
                pass

        def _status_text(self):
            state = "Active scan running" if self.active_running else "Idle"
            extra = ""
            if self.active_running or self.active_done:
                extra = u"  ·  active: %d requests, %d usable responses" % (
                    self.active_done, self.active_found)
            if getattr(self, "sync", None) is not None:
                extra += u"  ·  browser sync on :%d" % self.sync.port
            if getattr(self, "db_job", None):
                extra += u"  ·  " + self.db_job
            elif not len(self.vulndb):
                extra += u"  ·  no vulnerability databases"
            total = len(self.model.rows)
            shown = len(self.model.scoped_rows()) if self.model.scope else total
            count = (u"%d of %d components in scope" % (shown, total) if shown != total
                     else u"%d components" % total)
            return u"%s  ·  %s  ·  %d responses analysed%s" % (
                state, count, len(self.seen_urls), extra)

        def _set_status(self, text=None):
            msg = (text or self._status_text()).strip()
            SwingUtilities.invokeLater(lambda: self.status.setText(msg))

        def _refresh_ui(self):
            try:
                # reindex() fires a full table change, which clears the selection:
                # remember the selected component and select it again, so passive
                # traffic does not keep pulling the row out from under the reader.
                keep = None
                vr = self.table.getSelectedRow()
                if vr >= 0:
                    try:
                        keep = self.model.view[self.table.convertRowIndexToModel(vr)]
                    except Exception:
                        keep = None
                self.model.reindex()
                if keep is not None and keep in self.model.view:
                    vi = self.table.convertRowIndexToView(self.model.view.index(keep))
                    if vi >= 0:
                        self.table.setRowSelectionInterval(vi, vi)
                self.status.setText(self._status_text())
                self._refresh_triage()
            except Exception as exc:
                self.log("[!] ui: %s" % exc)

        def _refresh_hosts(self):
            def run():
                try:
                    hosts = []
                    for item in list(self._cb.getProxyHistory())[-4000:]:
                        svc = item.getHttpService()
                        h = "%s://%s%s" % (svc.getProtocol(), svc.getHost(),
                                           "" if svc.getPort() in (80, 443)
                                           else ":%d" % svc.getPort())
                        if h not in hosts:
                            hosts.append(h)
                    SwingUtilities.invokeLater(lambda: self._fill_hosts(hosts))
                except Exception as exc:
                    self.log("[!] host refresh: %s" % exc)
            t = threading.Thread(target=run)
            t.setDaemon(True)
            t.start()

        def _fill_hosts(self, hosts):
            sel = self.host_box.getSelectedItem()
            self.host_box.removeAllItems()
            for h in hosts[-60:]:
                self.host_box.addItem(h)
            if sel:
                self.host_box.setSelectedItem(sel)

        # ------------------------------------------------------------ bodies
        def _body_text(self, resp, analyzed):
            """Response body as text, gunzipping when Burp has not already.

            makeHttpRequest() responses are raw: a gzipped bundle fed straight to
            the regexes is binary noise and detects nothing."""
            raw = resp[analyzed.getBodyOffset():]
            enc = ""
            try:
                for h in analyzed.getHeaders():
                    if h.lower().startswith("content-encoding:"):
                        enc = h.split(":", 1)[1].strip().lower()
            except Exception:
                pass
            if enc and ("gzip" in enc or "deflate" in enc):
                try:
                    import jarray
                    from java.io import ByteArrayInputStream, ByteArrayOutputStream
                    from java.util.zip import GZIPInputStream, InflaterInputStream
                    bis = ByteArrayInputStream(raw)
                    zin = GZIPInputStream(bis) if "gzip" in enc else InflaterInputStream(bis)
                    bos = ByteArrayOutputStream()
                    buf = jarray.zeros(16384, "b")
                    while True:
                        n = zin.read(buf)
                        if n <= 0:
                            break
                        bos.write(buf, 0, n)
                    raw = bos.toByteArray()
                except Exception as exc:
                    self.log("[!] decompress (%s) failed: %s" % (enc, exc))
            elif enc and "br" in enc:
                self.log("[!] brotli body cannot be decoded here: %s" % enc)
            return self._helpers.bytesToString(raw)

        def _interesting(self, url, mime):
            path = (url or "").split("?")[0].lower()
            if path.endswith(self.SKIP):
                return False
            if path.endswith(self.INTERESTING):
                return True
            for t in ("script", "javascript", "html", "json", "css"):
                if t in (mime or ""):
                    return True
            return False

        # ------------------------------------------------------------ passive
        def processHttpMessage(self, tool_flag, is_request, message):
            if is_request or not self.cb_passive.isSelected():
                return
            # Only the tester's own browsing: Scanner and Intruder send thousands of
            # fuzzed URLs that would crowd real files out of the queue. This extension's
            # own requests come through here too; they are analysed where they are made.
            if tool_flag not in (self._cb.TOOL_PROXY, self._cb.TOOL_REPEATER):
                return
            try:
                info = self._helpers.analyzeRequest(message)
                if self.cb_scope.isSelected() and not self._cb.isInScope(info.getUrl()):
                    return
                self._remember_session(message, info)
                self._enqueue(str(info.getUrl()), message, "passive")
            except Exception as exc:
                self.log("[!] passive: %s" % exc)

        def _enqueue(self, url, message, origin):
            """Queue a response for analysis. Returns "queued", "seen" (already
            analysed), "ignored" (not a script, page, stylesheet or JSON) or
            "no-body" (nothing to analyse yet)."""
            key = url.split("#")[0]
            try:
                resp = message.getResponse()
                if not resp:
                    return "no-body"
                analyzed = self._helpers.analyzeResponse(resp)
                status = analyzed.getStatusCode()
                # Only a real body marks a URL as done. A 304 (the browser had it
                # cached), a redirect or an error page used to be marked "seen",
                # so the file itself was never analysed when it did arrive.
                if not (200 <= status < 300) or len(resp) <= analyzed.getBodyOffset():
                    return "no-body"
                mime = ((analyzed.getStatedMimeType() or "") + " " +
                        (analyzed.getInferredMimeType() or "")).lower()
                # Before decoding or saving anything: images, fonts and media were
                # decoded to text and copied to Burp's temp files, then discarded.
                if not self._interesting(key, mime):
                    return "ignored"
                with self.lock:
                    if key in self.seen_urls:
                        return "seen"
                    self.seen_urls.add(key)
                body = self._body_text(resp, analyzed)
                job = (key, body, mime, self._cb.saveBuffersToTempFiles(message),
                       origin, self.gen)
                while not self.unloaded:
                    try:
                        # An import or a selection waits for room. The proxy never does:
                        # it drops the oldest waiting response instead.
                        self.queue.put(job, origin != "passive", 0.25)
                        return "queued"
                    except Full:
                        if origin == "passive":
                            self._drop_oldest()
                return "no-body"
            except Exception as exc:
                self.log("[!] enqueue %s: %s" % (url, exc))
                return "no-body"

        def _drop_oldest(self):
            try:
                old = self.queue.get_nowait()
            except Empty:
                return
            with self.lock:
                self.dropped += 1
                # Never analysed, so it must not count as seen: a later import retries it.
                self.seen_urls.discard(old[0])

        def _passive_worker(self):
            while not self.unloaded:
                try:
                    try:
                        url, body, mime, rr, origin, gen = self.queue.get(True, 1)
                    except Empty:
                        continue
                    if gen == self.gen:          # queued before a Clear: drop it
                        self._analyze(url, body, mime, rr, origin, gen)
                except Exception as exc:
                    self.log("[!] worker: %s" % exc)

        def _import(self, history):
            def run():
                try:
                    items = list(self._cb.getProxyHistory() if history
                                 else self._cb.getSiteMap(None))
                    label = "proxy history" if history else "site map"
                    self.log("[*] importing %d items from %s ..." % (len(items), label))
                    self._set_status("   importing %d items..." % len(items))
                    queued = skipped_scope = no_resp = dupes = ignored = 0
                    for msg in items:
                        if self.unloaded:
                            return
                        try:
                            info = self._helpers.analyzeRequest(msg)
                            if self.cb_scope.isSelected() and not self._cb.isInScope(info.getUrl()):
                                skipped_scope += 1
                                continue
                            self._remember_session(msg, info)
                            got = self._enqueue(str(info.getUrl()), msg, "import")
                            if got == "queued":
                                queued += 1
                            elif got == "seen":
                                dupes += 1
                            elif got == "ignored":
                                ignored += 1
                            else:
                                no_resp += 1
                        except Exception:
                            continue
                    self.log("[*] import: %d queued, %d already analysed, %d out of scope, "
                             "%d not scripts/pages/styles/JSON, %d without a usable "
                             "response (none, 304, redirect or error)"
                             % (queued, dupes, skipped_scope, ignored, no_resp))
                    if queued == 0:
                        if skipped_scope:
                            self.log("[!] everything was discarded by the scope filter. "
                                     "Untick 'In-scope only', or set Target > Scope.")
                        elif len(items) == 0:
                            self.log("[!] %s is EMPTY in this Burp session - browse the "
                                     "target through this Burp first." % label)
                        elif dupes:
                            self.log("[*] nothing new; these were already analysed. "
                                     "Press Clear first to re-analyse.")
                        else:
                            self.log("[!] nothing usable: %d items had no stored response."
                                     % no_resp)
                    self._refresh_hosts()
                    self._set_status()
                except Exception as exc:
                    self.log("[!] import failed: %s" % exc)
            t = threading.Thread(target=run)
            t.setDaemon(True)
            t.start()

        # ------------------------------------------------------------ session
        def _remember_session(self, message, info=None):
            """Keep the freshest request per host so active scanning inherits the
            live session (cookies, bearer tokens, custom headers)."""
            try:
                info = info or self._helpers.analyzeRequest(message)
                host = message.getHttpService().getHost()
                keep = []
                for h in list(info.getHeaders())[1:]:
                    low = h.lower()
                    if low.startswith(("cookie:", "authorization:", "user-agent:",
                                       "accept-language:", "x-", "referer:", "origin:",
                                       "authentication:", "auth-token:", "csrf")):
                        keep.append(h)
                if keep:
                    with self.lock:
                        self.session_headers[host] = keep
            except Exception:
                pass

        def _cookie_jar_header(self, host):
            try:
                pairs = []
                for c in self._cb.getCookieJarContents():
                    dom = (c.getDomain() or "").lstrip(".")
                    if dom and (host == dom or host.endswith("." + dom)):
                        pairs.append("%s=%s" % (c.getName(), c.getValue()))
                if pairs:
                    return "Cookie: " + "; ".join(pairs)
            except Exception:
                pass
            return None

        def _build_request(self, u):
            host = u.getHost()
            path = u.getPath() or "/"
            if u.getQuery():
                path += "?" + u.getQuery()
            headers = ArrayList()
            headers.add("GET %s HTTP/1.1" % path)
            headers.add("Host: %s%s" % (host, "" if u.getPort() in (-1, 80, 443)
                                        else ":%d" % u.getPort()))
            with self.lock:
                stored = list(self.session_headers.get(host, []))
            have_cookie = False
            for h in stored:
                headers.add(h)
                if h.lower().startswith("cookie:"):
                    have_cookie = True
            if not have_cookie:
                cj = self._cookie_jar_header(host)
                if cj:
                    headers.add(cj)
            headers.add("Accept: */*")
            headers.add("Accept-Encoding: identity")
            headers.add("Connection: close")
            return self._helpers.buildHttpMessage(headers, None)

        def _fetch(self, url, _depth=0, _chain=None):
            """GET one URL with the live session, following redirects manually.

            makeHttpRequest() does NOT follow 3xx, so without this an active scan
            dead-ends on the first redirect with an empty body. Every hop is also
            analysed in its own right: an SSO or consent interstitial loads its own
            scripts, and those libraries are part of the attack surface.
            """
            chain = _chain if _chain is not None else []
            try:
                u = URL(url)
                port = u.getPort() if u.getPort() != -1 else (443 if u.getProtocol() == "https" else 80)
                svc = self._helpers.buildHttpService(u.getHost(), port, u.getProtocol())
                rr = self._cb.makeHttpRequest(svc, self._build_request(u))
                resp = rr.getResponse()
                if not resp:
                    return None
                analyzed = self._helpers.analyzeResponse(resp)
                status = analyzed.getStatusCode()
                mime = ((analyzed.getStatedMimeType() or "") + " " +
                        (analyzed.getInferredMimeType() or "")).lower()
                body = self._body_text(resp, analyzed)

                if 300 <= status < 400 and _depth < self.MAX_REDIRECTS:
                    location = None
                    for h in analyzed.getHeaders():
                        if h.lower().startswith("location:"):
                            location = h.split(":", 1)[1].strip()
                            break
                    if location:
                        try:
                            target = str(URL(URL(url), location))
                        except Exception:
                            target = None
                        # _discover applies the scope filter to links; a Location
                        # header must get the same test, or a target redirect
                        # walks the authenticated scanner onto an out-of-scope
                        # host while the UI still says "In-scope only".
                        if (target and self.cb_scope.isSelected()
                                and not self._cb.isInScope(URL(target))):
                            self.log("[*] redirect target out of scope, not "
                                     "followed: %s" % target)
                            target = None
                        # A safe-looking link can redirect to /logout; the hop
                        # gets the same test as a link, or it ends our session.
                        if (target and not self.cb_unsafe.isSelected()
                                and core.is_unsafe_url(target)):
                            with self.lock:
                                self.unsafe_skipped.add(target)
                            self.log("[*] redirect to a logout/delete-looking URL, "
                                     "not followed: %s" % target)
                            target = None
                        if target and target not in chain:
                            chain.append(url)
                            with self.lock:
                                self.redirects.append((url, status, target))
                            # the hop itself may carry scripts - fingerprint it
                            if body and body.strip():
                                self._analyze(url, body, mime, rr, "redirect-hop")
                            if self.cb_debug.isSelected():
                                self.log("[>] %d %s -> %s" % (status, url, target))
                            return self._fetch(target, _depth + 1, chain)
                return status, mime, body, rr
            except Exception as exc:
                if self.cb_debug.isSelected():
                    self.log("[!] fetch %s: %s" % (url, exc))
                return None

        # ------------------------------------------------------------ active
        def on_start_active(self, event, target=None):
            if self.active_running:
                self.log("[*] an active scan is already running")
                return
            # target: passed straight in by the context menu. Reading it back from
            # the host box raced the box update and scanned the previous host.
            target = target or self.host_box.getSelectedItem()
            if not target:
                self.log("[!] pick a host first (Refresh fills the list from proxy history)")
                return
            target = str(target).strip().rstrip("/")
            if not target.startswith("http"):
                target = "https://" + target
            self.stop_flag.clear()
            self.active_running = True
            self.active_done = self.active_found = 0
            self.btn_start.setEnabled(False)
            self.btn_stop.setEnabled(True)
            t = threading.Thread(target=lambda: self._active_run(target))
            t.setDaemon(True)
            t.start()

        def on_stop_active(self, event):
            self.stop_flag.set()
            self.log("[*] stop requested - finishing in-flight requests")

        def _active_run(self, base):
            try:
                threads = max(1, min(32, int(self.f_threads.getText() or "8")))
                depth = max(1, min(10, int(self.f_depth.getText() or "4")))
                max_req = max(10, int(self.f_max.getText() or "1500"))
            except ValueError:
                threads, depth, max_req = 8, 4, 1500
            host = URL(base).getHost()
            scan_gen = self.gen

            def same_host(u):
                try:
                    return URL(u).getHost() == host
                except Exception:
                    return False

            def offhost_asset(u):
                return u.split("?")[0].lower().endswith((".js", ".mjs", ".cjs", ".css"))
            self.unsafe_skipped = set()
            follow_unsafe = self.cb_unsafe.isSelected()
            self.log("[*] active scan %s (threads=%d depth=%d max=%d)"
                     % (base, threads, depth, max_req))
            if host not in self.session_headers:
                self.log("[!] no session captured for %s - browse it through Burp first "
                         "or this scan runs UNAUTHENTICATED" % host)

            seeds = set([base + "/"])
            for getter in (self._cb.getProxyHistory, lambda: self._cb.getSiteMap(base)):
                try:
                    for item in list(getter()):
                        try:
                            u = self._helpers.analyzeRequest(item).getUrl()
                            if u.getHost() == host:
                                if not follow_unsafe and core.is_unsafe_url(str(u)):
                                    self.unsafe_skipped.add(str(u))
                                    continue
                                seeds.add(str(u))
                        except Exception:
                            continue
                except Exception:
                    pass
            if self.cb_manifests.isSelected():
                for p in MANIFEST_PATHS:
                    seeds.add(base + p)
            self.log("[*] %d seed URLs" % len(seeds))

            q = Queue()
            for s in seeds:
                q.put((s, 0))
            local_seen = set(seeds)
            seen_lock = threading.Lock()
            counter = [0]
            # Workers that are mid-fetch and may still enqueue more work. Exiting
            # on an empty queue alone collapsed the pool: while the first worker
            # waited on the seed response, every other worker timed out and quit
            # for good, so the scan ran single-threaded and could finish early
            # with URLs still queued - while logging "active scan done".
            in_flight = [0]

            def worker():
                while not self.stop_flag.is_set():
                    try:
                        url, d = q.get(True, 3)
                    except Exception:
                        with seen_lock:
                            idle = in_flight[0] == 0
                        if idle and q.empty():
                            return
                        continue
                    with seen_lock:
                        if counter[0] >= max_req:
                            self.stop_flag.set()
                            return
                        counter[0] += 1
                        in_flight[0] += 1
                    try:
                        res = self._fetch(url)
                        self.active_done += 1
                        if self.active_done % 10 == 0:
                            self._set_status()
                        if not res:
                            continue
                        status, mime, body, rr = res
                        if status >= 400 or not body:
                            continue
                        self.active_found += 1
                        self._remember_session(rr)
                        self._analyze(url, body, mime, rr, "active", scan_gen)
                        if d >= depth or not same_host(url):
                            # A third-party script is analysed, not crawled from.
                            continue
                        for nxt in self._discover(url, body, mime):
                            if not same_host(nxt) and not offhost_asset(nxt):
                                # Off the target, fetch only what the page itself
                                # loads (scripts, styles): never follow a link to
                                # another site, or guess its .map files.
                                continue
                            if not follow_unsafe and core.is_unsafe_url(nxt):
                                # GET is not always safe: following /logout ends the
                                # session this scan runs on.
                                with seen_lock:
                                    self.unsafe_skipped.add(nxt)
                                continue
                            with seen_lock:
                                if nxt in local_seen or len(local_seen) > max_req * 8:
                                    continue
                                local_seen.add(nxt)
                            q.put((nxt, d + 1))
                    except Exception as exc:
                        self.log("[!] active worker: %s" % exc)
                    finally:
                        # must drop to zero only once this worker can no longer
                        # enqueue, or the others exit while work is still coming
                        with seen_lock:
                            in_flight[0] -= 1

            pool = []
            for _ in range(threads):
                t = threading.Thread(target=worker)
                t.setDaemon(True)
                t.start()
                pool.append(t)
            for t in pool:
                t.join()

            self.active_running = False
            SwingUtilities.invokeLater(lambda: self.btn_start.setEnabled(True))
            SwingUtilities.invokeLater(lambda: self.btn_stop.setEnabled(False))
            self._set_status()
            self.log("[*] active scan done: %d requests, %d usable responses, %d components"
                     % (self.active_done, self.active_found, len(self.model.rows)))
            if self.unsafe_skipped:
                sample = sorted(self.unsafe_skipped)
                self.log("[*] %d logout/destructive-looking URL(s) not requested (Tools > "
                         "Active scan follows logout/delete links to include them), e.g.:"
                         % len(sample))
                for u in sample[:5]:
                    self.log("      %s" % u[:140])

        def _discover(self, base_url, body, mime):
            out = set()
            try:
                kind = "html" if ("html" in (mime or "") or
                                  base_url.rstrip("/").endswith(("/", ".html"))) else "js"
                low = base_url.split("?")[0].lower()
                if "json" in (mime or "") or low.endswith((".json", "sw.js", "service-worker.js")):
                    raw = extract_links(body, "json") | extract_manifest_assets(body)
                else:
                    raw = extract_links(body, kind)
                if self.cb_chunks.isSelected():
                    raw |= guess_webpack_chunks(body)
                # meta-refresh and JS location hops: no HTTP client follows these,
                # so without them the scan stops at a "redirecting..." page
                for r in core.extract_redirects(body):
                    try:
                        target = str(URL(URL(base_url), r))
                    except Exception:
                        continue
                    if target.startswith("http") and target != base_url:
                        with self.lock:
                            self.redirects.append((base_url, "client", target))
                        raw.add(target)
                m = RE_NEXT_BUILDID.search(body or "")
                if m:
                    for suffix in ("_buildManifest.js", "_ssgManifest.js"):
                        raw.add("/_next/static/%s/%s" % (m.group(1), suffix))
                for r in raw:
                    r = (r or "").strip()
                    if not r or r.startswith(("data:", "javascript:", "mailto:", "#", "blob:")):
                        continue
                    try:
                        absolute = str(URL(URL(base_url), r))
                    except Exception:
                        continue
                    if not absolute.startswith("http"):
                        continue
                    if absolute.split("?")[0].lower().endswith(self.SKIP):
                        continue
                    if self.cb_scope.isSelected() and not self._cb.isInScope(URL(absolute)):
                        continue
                    out.add(absolute)
                    if self.cb_maps.isSelected() and absolute.split("?")[0].lower().endswith((".js", ".mjs")):
                        out.add(absolute.split("?")[0] + ".map")
            except Exception as exc:
                self.log("[!] discover: %s" % exc)
            return out

        # ------------------------------------------------------------ analysis
        def _analyze(self, url, body, mime, rr, origin, gen=None):
            if not body or not self._interesting(url, mime):
                return
            gen = self.gen if gen is None else gen
            if gen != self.gen:
                return
            # R4: nothing fails silently. detect() cuts the text at this limit,
            # so anything past it is invisible unless we say so.
            if len(body) > core.DEFAULT_SCAN_LIMIT:
                with self.lock:
                    self.oversized += 1
                self.log("[!] %s is %d B: only the first %d B were scanned"
                         % (url[:90], len(body), core.DEFAULT_SCAN_LIMIT))
            findings = core.detect_path(url)
            is_map = (url.split("?")[0].endswith(".map")
                      or body.lstrip()[:14].startswith('{"version":3'))
            if is_map:
                maps, sources = core.detect_sourcemap(body, url)
                findings.extend(maps)
                for name, text in sources:
                    label = "%s -> %s" % (url, name)
                    findings.extend(core.detect(text, label, do_presence=False))
                    if self.retire:
                        findings.extend(self.retire.scan(label, text))
            else:
                findings.extend(core.detect(body, url))
                if self.retire:
                    findings.extend(self.retire.scan(url, body))
                if "html" in (mime or "") or url.split("?")[0].endswith((".html", "/")):
                    findings.extend(core.detect_html_extras(body, url))
            if self.cb_debug.isSelected():
                names = sorted(set("%s %s" % (f["component"], f["version"]) for f in findings))
                self.log("[d] %s | %s | %d B | %d findings: %s"
                         % (url[:100], (mime or "?").strip()[:30], len(body),
                            len(findings), ", ".join(names[:8]) or "-"))
            self._record(findings, rr, origin, gen)

            if origin in ("passive", "import") and ("html" in (mime or "")):
                for r in core.extract_redirects(body):
                    try:
                        target = str(URL(URL(url), r))
                    except Exception:
                        continue
                    if target.startswith("http") and target != url:
                        with self.lock:
                            known = target in self.seen_urls
                        if not known and self.cb_debug.isSelected():
                            self.log("[>] client redirect seen: %s -> %s" % (url, target))

            if (origin in ("passive", "import") and self.cb_maps.isSelected()
                    and not is_map and url.split("?")[0].endswith((".js", ".mjs"))):
                target = None
                m = core.RE_SOURCEMAP.search(body)
                if m and not m.group(1).startswith("data:"):
                    try:
                        target = str(URL(URL(url), m.group(1)))
                    except Exception:
                        target = None
                else:
                    target = url.split("?")[0] + ".map"
                if target and not self._url_in_scope(target):
                    # Passive capture sees every host the browser talks to. Fetching
                    # (or guessing) a .map from a third-party CDN is a request to a
                    # host the engagement may not cover, so only in-scope hosts.
                    if not self.map_scope_hint:
                        self.map_scope_hint = True
                        self.log("[*] .map files are fetched only from hosts in Burp's "
                                 "Target > Scope. Add the target to scope to fetch them.")
                    target = None
                if target:
                    with self.lock:
                        if target in self.seen_urls:
                            return
                        self.seen_urls.add(target)
                    res = self._fetch(target)
                    if res and res[0] == 200 and res[2].strip().startswith("{"):
                        self.log("[+] sourcemap: %s" % target)
                        self._analyze(target, res[2], "application/json", res[3], origin, gen)

        def _record(self, findings, rr, origin, gen=None):
            if not findings:
                return
            raise_rows = []
            with self.lock:
                if gen is not None and gen != self.gen:
                    return
                for f in findings:
                    comp = (f["component"] or "").strip()
                    if not comp:
                        continue
                    key = (comp.lower(), f["version"])
                    row = self.index.get(key)
                    if row is None:
                        vulns = (self.vulndb.vulns_for(comp, f["version"])
                                 if len(self.vulndb) else [])
                        row = {"component": comp, "version": f["version"],
                               "confidence": f["confidence"], "methods": set(),
                               "locations": [], "vulns": vulns, "req_resp": rr,
                               "origins": set(), "_seen_locs": set()}
                        self.index[key] = row
                        self.model.rows.append(row)
                    row["origins"].add(origin)
                    if core.CONFIDENCE_ORDER[f["confidence"]] < core.CONFIDENCE_ORDER[row["confidence"]]:
                        row["confidence"] = f["confidence"]
                    row["methods"].add(f["method"])
                    # The same file analysed twice (an active scan of pages already
                    # browsed) is one location, not two: hits count evidence.
                    lk = (f["file"], f["line"], f["col"], f["method"])
                    seen_locs = row.setdefault("_seen_locs", set())
                    if lk not in seen_locs and len(row["locations"]) < 200:
                        seen_locs.add(lk)
                        row["locations"].append({"file": f["file"], "line": f["line"],
                                                 "col": f["col"], "evidence": f["evidence"],
                                                 "method": f["method"]})
                    if row["vulns"] and self.cb_issues.isSelected():
                        raise_rows.append(row)
            # Outside the lock: Burp files issues slowly, and the proxy listener waits on it.
            for row in raise_rows:
                self._raise_issue(row, rr)
            SwingUtilities.invokeLater(lambda: self._refresh_ui())

        def _raise_issue(self, row, rr):
            key = (row["component"].lower(), row["version"])
            rr = rr or row.get("req_resp")
            if rr is None:
                return
            # Claim the key first: the worker and a re-score can both get here.
            with self.issue_lock:
                if key in self.issued:
                    return
                self.issued.add(key)
            try:
                info = self._helpers.analyzeRequest(rr)
                self._cb.addScanIssue(ComponentIssue(rr.getHttpService(), info.getUrl(),
                                                     rr, row))
                self.log("[!] issue raised: %s %s" % (row["component"], row["version"]))
            except Exception as exc:
                with self.issue_lock:
                    self.issued.discard(key)
                self.log("[!] addScanIssue: %s" % exc)

        def on_push_issues(self, event):
            with self.lock:
                rows = self._sorted_rows()
                anchor = None
                for r in rows:
                    if r.get("req_resp") is not None:
                        anchor = r["req_resp"]
                        break
            if anchor is None:
                self.log("[!] nothing to send yet")
                return
            try:
                info = self._helpers.analyzeRequest(anchor)
                self._cb.addScanIssue(InventoryIssue(anchor.getHttpService(),
                                                     info.getUrl(), anchor, rows))
                n = 0
                for r in rows:
                    if r["vulns"]:
                        self._raise_issue(r, r.get("req_resp"))
                        n += 1
                self.log("[*] inventory issue raised (%d components, %d vulnerable)"
                         % (len(rows), n))
            except Exception as exc:
                self.log("[!] push issues: %s" % exc)

        # ------------------------------------------------------------ diagnostics
        def on_diagnostics(self, event):
            def run():
                try:
                    self.log("--- diagnostics ---")
                    hist = list(self._cb.getProxyHistory())
                    smap = list(self._cb.getSiteMap(None))
                    self.log("proxy history items : %d" % len(hist))
                    self.log("site map items      : %d" % len(smap))
                    in_scope = with_resp = js_like = 0
                    sample = []
                    for msg in hist[:4000]:
                        try:
                            info = self._helpers.analyzeRequest(msg)
                            url = str(info.getUrl())
                            if self._cb.isInScope(info.getUrl()):
                                in_scope += 1
                            resp = msg.getResponse()
                            if resp:
                                with_resp += 1
                                analyzed = self._helpers.analyzeResponse(resp)
                                mime = ((analyzed.getStatedMimeType() or "") + " " +
                                        (analyzed.getInferredMimeType() or "")).lower()
                                if self._interesting(url, mime):
                                    js_like += 1
                                    if len(sample) < 5:
                                        sample.append("%s [%s]" % (url[:100], mime.strip()[:28]))
                        except Exception:
                            continue
                    self.log("in Burp scope       : %d" % in_scope)
                    self.log("with a response     : %d" % with_resp)
                    self.log("JS/HTML/CSS/JSON    : %d" % js_like)
                    self.log("already analysed    : %d urls" % len(self.seen_urls))
                    self.log("components found    : %d" % len(self.model.rows))
                    self.log("analysis queue      : %d waiting" % self.queue.qsize())
                    self.log("core engine         : %s, %d signatures, %d markers"
                             % (core.__version__, len(core.SIG_COMPILED),
                                len(core.MARKER_COMPILED)))
                    self.log("redirect hops seen  : %d" % len(self.redirects))
                    for src, st, dst in self.redirects[:8]:
                        self.log("  %-6s %s -> %s" % (st, src[:70], dst[:70]))
                    self.log("vulnerability DBs   : %s"
                             % (", ".join(self.vulndb.labels()) if len(self.vulndb)
                                else "NONE LOADED - no severities will be shown"))
                    sev_counts = {}
                    for row in self.model.rows:
                        if row["vulns"]:
                            lab = core.severity_label(core.max_severity(row["vulns"]))
                            sev_counts[lab] = sev_counts.get(lab, 0) + 1
                    if sev_counts:
                        self.log("by severity         : %s"
                                 % ", ".join("%s=%d" % (k, sev_counts[k])
                                             for k in ("Critical", "High", "Medium", "Low")
                                             if k in sev_counts))
                    self.log("scope filter        : %s"
                             % ("ON" if self.cb_scope.isSelected() else "off"))
                    if self.oversized:
                        self.log("cut at scan limit   : %d file(s)" % self.oversized)
                    if self.dropped:
                        self.log("dropped, queue full : %d (Import > Proxy history "
                                 "analyses them)" % self.dropped)
                    for s in sample:
                        self.log("  sample: %s" % s)
                    if len(hist) == 0:
                        self.log("=> PROBLEM: proxy history is empty. Browse the target "
                                 "through this Burp instance first.")
                    elif in_scope == 0 and self.cb_scope.isSelected():
                        self.log("=> PROBLEM: nothing is in Burp's scope and the scope "
                                 "filter is ON. Untick 'In-scope only'.")
                    elif js_like == 0:
                        self.log("=> PROBLEM: no JS/HTML responses in history.")
                    else:
                        self.log("=> history looks usable - use Import > Proxy history.")
                    self.log("--- end ---")
                except Exception as exc:
                    self.log("[!] diagnostics: %s" % exc)
            t = threading.Thread(target=run)
            t.setDaemon(True)
            t.start()

        def on_selftest(self, event):
            def run():
                self.log("--- detection self-test (same suite as jsinv.py --selftest) ---")
                try:
                    ok, bad, lines = core.run_selftest()
                    for line in lines:
                        self.log("  " + line)
                    if bad:
                        self.log("=> %d REGRESSIONS - this extension will under-report." % bad)
                    else:
                        self.log("=> all %d checks pass; detection matches the CLI exactly." % ok)
                except Exception as exc:
                    self.log("[!] self-test: %s" % exc)
            t = threading.Thread(target=run)
            t.setDaemon(True)
            t.start()

        # ------------------------------------------------------------ menu
        def createMenuItems(self, invocation):
            menu = ArrayList()
            menu.add(JMenuItem("Scan selected for JS components",
                               actionPerformed=lambda e: self._scan_selected(invocation)))
            menu.add(JMenuItem("Active scan this host for JS components",
                               actionPerformed=lambda e: self._active_from_menu(invocation)))
            return menu

        def _scan_selected(self, invocation):
            try:
                n = seen = ignored = 0
                for msg in invocation.getSelectedMessages():
                    if msg.getResponse():
                        info = self._helpers.analyzeRequest(msg)
                        self._remember_session(msg, info)
                        got = self._enqueue(str(info.getUrl()), msg, "manual")
                        if got == "queued":
                            n += 1
                        elif got == "seen":
                            seen += 1
                        elif got == "ignored":
                            ignored += 1
                self.log("[*] queued %d selected response(s)%s%s" % (
                    n, ", %d already analysed (Clear results to analyse again)" % seen
                    if seen else "",
                    ", %d skipped (not a script, page, stylesheet or JSON)" % ignored
                    if ignored else ""))
            except Exception as exc:
                self.log("[!] context scan: %s" % exc)

        def _active_from_menu(self, invocation):
            try:
                msgs = invocation.getSelectedMessages()
                if not msgs:
                    return
                svc = msgs[0].getHttpService()
                base = "%s://%s%s" % (svc.getProtocol(), svc.getHost(),
                                      "" if svc.getPort() in (80, 443)
                                      else ":%d" % svc.getPort())
                self._remember_session(msgs[0])
                self.host_box.setSelectedItem(base)
                self.on_start_active(None, base)
            except Exception as exc:
                self.log("[!] active from menu: %s" % exc)

        # ------------------------------------------------------------ export
        def _sorted_rows(self):
            return sorted(self.model.scoped_rows(),
                          key=lambda r: (r["component"].lower(),
                                         core.ver_key(r["version"] or "0")))

        def _choose_file(self, save, title):
            chooser = JFileChooser()
            chooser.setDialogTitle(title)
            res = (chooser.showSaveDialog(self.panel) if save
                   else chooser.showOpenDialog(self.panel))
            if res == JFileChooser.APPROVE_OPTION:
                return chooser.getSelectedFile().getAbsolutePath()
            return None

        def _main_host(self):
            """The host most rows were found on, or "burp"."""
            hosts = {}
            for r in self.model.scoped_rows():
                for loc in r["locations"][:1]:
                    m = re.match(r'https?://([^/:?#]+)', loc["file"] or "")
                    if m:
                        hosts[m.group(1)] = hosts.get(m.group(1), 0) + 1
            return max(hosts, key=hosts.get) if hosts else "burp"

        def _export_name(self, ext):
            host = re.sub(r'[^\w.-]', "_", self._main_host())
            return "jsinv-%s-%s.%s" % (host, time.strftime("%Y%m%d-%H%M"), ext)

        def _choose_save(self, title, ext, kind):
            """Save dialog that filters by type, suggests a name, adds the extension
            when it is left off and asks before replacing a file."""
            last = ext.split(".")[-1]   # json of cdx.json: all the filter can match
            chooser = JFileChooser()
            if self._export_dir is not None:
                chooser.setCurrentDirectory(self._export_dir)
            chooser.setDialogTitle(title)
            chooser.setFileFilter(FileNameExtensionFilter("%s (*.%s)" % (kind, ext), last))
            chooser.setSelectedFile(File(chooser.getCurrentDirectory(), self._export_name(ext)))
            while True:
                if chooser.showSaveDialog(self.panel) != JFileChooser.APPROVE_OPTION:
                    return None
                path = chooser.getSelectedFile().getAbsolutePath()
                if not path.lower().endswith("." + last):
                    path += "." + ext
                if os.path.exists(path):
                    answer = JOptionPane.showConfirmDialog(
                        self.panel, "%s already exists.\nReplace it?" % os.path.basename(path),
                        title, JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE)
                    if answer != JOptionPane.YES_OPTION:
                        chooser.setSelectedFile(File(path))
                        continue
                self._export_dir = File(path).getParentFile()
                return path

        def _write_export(self, path, text, encoding, label, count):
            """Write a whole export; a failure is shown, not only logged."""
            try:
                f = io.open(path, "w", encoding=encoding, newline="")
                try:
                    f.write(core._u(text))
                finally:
                    f.close()
            except (Exception, Throwable) as exc:
                self.log("[!] %s export failed: %s" % (label, exc))
                JOptionPane.showMessageDialog(
                    self.panel, "Could not write the %s file:\n%s\n\n%s" % (label, path, exc),
                    "Export failed", JOptionPane.ERROR_MESSAGE)
                return False
            self.log("[*] %s written: %s (%d components)" % (label, path, count))
            self._set_status(u"%s saved: %s" % (label, path))
            return True

        def on_load_db(self, event):
            path = self._choose_file(False, "Select retire.js jsrepository JSON")
            if path:
                self._load_in_background("retire", path, "retire.js")

        def _load_in_background(self, kind, path, label):
            def run():
                if self._load_db(kind, path):
                    self._rescore_all(label)
            t = threading.Thread(target=run, name="jsinv-db-load")
            t.setDaemon(True)
            t.start()

        def _rescore_all(self, label):
            """Re-evaluate every collected component against the current databases."""
            n = 0
            with self.lock:
                for row in self.model.rows:
                    if not row["version"]:
                        continue
                    found = self.vulndb.vulns_for(row["component"], row["version"])
                    if found:
                        n += 1
                    row["vulns"] = found
                # Only what "In-scope only" shows; raised after the lock is released,
                # since the proxy listener waits on it while Burp files each issue.
                to_raise = [r for r in self.model.scoped_rows() if r["vulns"]]
            if self.cb_issues.isSelected():
                for row in to_raise:
                    self._raise_issue(row, row.get("req_resp"))
            self.log("[*] %s: re-scored %d components, %d have advisories"
                     % (label, len(self.model.rows), n))
            SwingUtilities.invokeLater(lambda: self._refresh_ui())

        def on_load_osv(self, event):
            """OSV.dev data: a directory of advisory JSON, an all.zip, or one file.
            Databases > Update databases downloads the npm all.zip for you."""
            path = self._choose_file(False, "Select OSV directory, all.zip, or JSON")
            if path:
                self._load_in_background("osv", path, "OSV")

        def on_load_snyk(self, event):
            """Snyk data you generate yourself - `snyk test --json` output, an API
            response, or a {package: [vulns]} map. Snyk's database is proprietary
            and is not redistributable, so nothing ships with this extension."""
            path = self._choose_file(False, "Select Snyk JSON (snyk test --json output)")
            if path:
                self._load_in_background("snyk", path, "Snyk")

        def on_export_csv(self, event):
            path = self._choose_save("Export CSV", "csv", "CSV spreadsheet")
            if not path:
                return
            rows = self._sorted_rows()
            # utf-8-sig: the BOM makes Excel read UTF-8 rather than the local code
            # page; core.csv_document quotes properly and neutralises formulas.
            self._write_export(path, core.csv_document(rows), "utf-8-sig", "CSV", len(rows))

        def on_export_md(self, event):
            path = self._choose_save("Export Markdown", "md", "Markdown report")
            if not path:
                return
            rows = self._sorted_rows()
            meta = [("Source", "Burp Suite extension"),
                    ("Generated", time.strftime("%Y-%m-%d %H:%M:%S")),
                    ("Responses analysed", str(len(self.seen_urls))),
                    ("Active requests sent", str(self.active_done)),
                    ("Vulnerability data", core.describe_databases(self.vulndb))]
            if self.model.scope:
                meta.append(("Scope", "Burp Target > Scope only"))
            self._write_export(path, core.render_markdown(rows, meta), "utf-8",
                               "Markdown", len(rows))

        def on_export_sbom(self, event):
            path = self._choose_save("Export SBOM", "cdx.json", "CycloneDX SBOM")
            if not path:
                return
            rows = self._sorted_rows()
            text = json.dumps(core.cyclonedx(rows, self._main_host()), indent=2)
            self._write_export(path, text, "utf-8", "SBOM", len(rows))

        def on_clear(self, event):
            if self.active_running:
                self.stop_flag.set()
                self.log("[*] stopping the active scan")
            while True:                      # drop responses still waiting
                try:
                    self.queue.get_nowait()
                except Empty:
                    break
            with self.lock:
                self.gen += 1                # in-flight analyses now discard
                self.oversized = self.dropped = 0
                self.unsafe_skipped = set()
                self.model.rows = []
                self.index = {}
                self.seen_urls = set()
                self.issued = set()
                self.active_done = self.active_found = 0
                self.redirects = []
            SwingUtilities.invokeLater(lambda: self._refresh_ui())
            self.detail.setText("")
            self.log("[*] cleared")
