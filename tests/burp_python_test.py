# -*- coding: utf-8 -*-
"""The Python Burp extension (jsinv_burp.py) on Jython, against a simulated Burp:
no licence, no display. The burp.* interfaces are PortSwigger's own API jar.

    cd burp && ./gradlew pythonBurpTest
"""
import httplib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True

from burp import (IBurpExtenderCallbacks, ICookie, IExtensionHelpers, IHttpRequestResponse,  # noqa: E402
                  IHttpRequestResponsePersisted, IHttpService, IRequestInfo, IResponseInfo)
from java.io import ByteArrayOutputStream  # noqa: E402
from java.lang import String  # noqa: E402
from java.net import URL  # noqa: E402
from javax.swing.plaf.basic import BasicHTML  # noqa: E402
import jsinv_burp as jb  # noqa: E402
import jsinv_core as core  # noqa: E402

failed = []
passed = [0]


def check(name, ok):
    print("  %s  %s" % ("ok  " if ok else "FAIL", name))
    if ok:
        passed[0] += 1
    else:
        failed.append(name)


def wait_for(cond, secs=15):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def raw(text):
    return String(text).getBytes("ISO-8859-1")


class Service(IHttpService):
    def __init__(self, host, port, proto):
        self.v = (host, port, proto)

    def getHost(self):
        return self.v[0]

    def getPort(self):
        return self.v[1]

    def getProtocol(self):
        return self.v[2]


class Message(IHttpRequestResponsePersisted):
    def __init__(self, url, status=200, mime="script", body="", headers=(), req_headers=()):
        self.url, u = url, URL(url)
        self.svc = Service(u.getHost(), 443 if u.getProtocol() == "https" else 80, u.getProtocol())
        self.req_headers = ["GET %s HTTP/1.1" % u.getFile(), "Host: " + u.getHost()] + list(req_headers)
        self.status, self.mime = status, mime
        self.headers = ["HTTP/1.1 %d X" % status] + list(headers)
        self.resp = raw("\r\n".join(self.headers) + "\r\n\r\n" + body)

    def getRequest(self):
        return raw("\r\n".join(self.req_headers) + "\r\n\r\n")

    def getResponse(self):
        return self.resp

    def getHttpService(self):
        return self.svc


class ReqInfo(IRequestInfo):
    def __init__(self, m):
        self.m = m

    def getUrl(self):
        return URL(self.m.url)

    def getHeaders(self):
        return self.m.req_headers


class RespInfo(IResponseInfo):
    def __init__(self, resp):
        head = String(resp, "ISO-8859-1").split("\r\n\r\n")[0]
        self.lines, self.off = head.split("\r\n"), len(head) + 4

    def getStatusCode(self):
        return int(self.lines[0].split(" ")[1])

    def getHeaders(self):
        return self.lines

    def getBodyOffset(self):
        return self.off

    def getStatedMimeType(self):
        for l in self.lines:
            if l.startswith("X-Mime: "):
                return l[8:]
        return ""

    def getInferredMimeType(self):
        return ""


class Helpers(IExtensionHelpers):
    def analyzeRequest(self, m):
        return ReqInfo(m)

    def analyzeResponse(self, resp):
        return RespInfo(resp)

    def bytesToString(self, b):
        return String(b, "ISO-8859-1").toString()

    def buildHttpService(self, host, port, proto):
        return Service(host, port, proto)

    def buildHttpMessage(self, headers, body):
        return raw("\r\n".join(headers) + "\r\n\r\n")


class Cookie(ICookie):
    def getDomain(self):
        return "jar.test"

    def getName(self):
        return "sid"

    def getValue(self):
        return "fromjar"


class Callbacks(IBurpExtenderCallbacks):
    def __init__(self, settings):
        self.settings, self.issues, self.requests = settings, [], []
        self.history, self.site, self.out = [], {}, ByteArrayOutputStream()

    def getHelpers(self):
        return Helpers()

    def setExtensionName(self, n):
        self.name = n

    def getStdout(self):
        return self.out

    def registerHttpListener(self, x):
        pass

    def registerContextMenuFactory(self, x):
        pass

    def registerExtensionStateListener(self, x):
        pass

    def addSuiteTab(self, tab):
        self.tab = tab

    def loadExtensionSetting(self, k):
        return self.settings.get(k)

    def saveExtensionSetting(self, k, v):
        self.settings[k] = v

    def isInScope(self, url):
        return url.getHost() == "app.test"

    def getProxyHistory(self):
        return self.history

    def getSiteMap(self, prefix):
        return []

    def getCookieJarContents(self):
        return [Cookie()]

    def saveBuffersToTempFiles(self, m):
        return m

    def saveConfigAsJson(self, paths):
        return '{"target":{"scope":{"advanced_mode":false}}}'

    def addScanIssue(self, issue):
        self.issues.append(issue)

    def makeHttpRequest(self, svc, req):
        path = String(req, "ISO-8859-1").toString().split(" ")[1]
        self.requests.append((svc.getHost(), path, String(req, "ISO-8859-1").toString()))
        url = "%s://%s%s" % (svc.getProtocol(), svc.getHost(), path)
        status, mime, body, extra = self.site.get(url, (404, "html", "", ()))
        return Message(url, status, mime, body, ["X-Mime: " + mime] + list(extra))


def msg(url, mime, body, status=200, req_headers=()):
    return Message(url, status, mime, body, ["X-Mime: " + mime], req_headers)


def main():
    tmp = tempfile.mkdtemp()
    real_home = os.path.expanduser
    os.path.expanduser = lambda p: tmp if p == "~" else real_home(p)
    os.makedirs(os.path.join(tmp, ".jsinv"))
    # Databases as the extension saves them: found and loaded from ~/.jsinv at start.
    with open(os.path.join(tmp, ".jsinv", "jsrepository-v2.json"), "w") as f:
        json.dump({"jquery": {"vulnerabilities": [
            {"below": "3.5.0", "severity": "medium", "info": ["https://a.test"],
             "identifiers": {"CVE": ["CVE-2020-11022"], "summary": "XSS"}}], "extractors": {}}}, f)
    rec = {"id": "GHSA-x", "aliases": ["CVE-2020-8203"], "database_specific": {"severity": "HIGH"},
           "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [
               {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.19"}]}]}]}
    zf = zipfile.ZipFile(os.path.join(tmp, ".jsinv", "osv-npm.zip"), "w")
    zf.writestr("GHSA-x.json", json.dumps(rec))
    zf.writestr("MAL-1.json", json.dumps(dict(rec, id="MAL-1")))
    zf.close()

    cb = Callbacks({"auto_db": "0"})
    ext = jb.BurpExtender()
    ext.registerExtenderCallbacks(cb)
    log = lambda: cb.out.toString("UTF-8")
    names = lambda: dict((r["component"], r) for r in list(ext.model.rows))
    seen = lambda m, tool=cb.TOOL_PROXY: ext.processHttpMessage(tool, False, m)

    print("databases")
    check("both load from ~/.jsinv", wait_for(lambda: len(ext.vulndb.labels()) == 2))
    check("the OSV zip is read, without malicious-package records", "osv-npm.zip (1 records" in log())

    print("passive")
    seen(msg("https://app.test/js/jq.js", "script", "/*! jQuery v1.12.4 */ var x;",
             req_headers=["Cookie: s=live"]))
    check("a proxied script is identified", wait_for(lambda: "jQuery" in names()))
    check("its advisory is found and raised as an issue", wait_for(lambda: len(cb.issues) == 1)
          and "CVE-2020-11022" in cb.issues[0].getIssueDetail())
    seen(msg("https://app.test/js/fuzz.js?q=1", "script", "/*! Backbone.js 1.1.0 */"), cb.TOOL_INTRUDER)
    seen(msg("https://app.test/js/own.js", "script", "/*! Backbone.js 1.1.0 */"), cb.TOOL_EXTENDER)
    seen(msg("https://app.test/r.js", "script", "/*! Vue.js v2.6.14 */"), cb.TOOL_REPEATER)
    check("Repeater is analysed", wait_for(lambda: "Vue.js" in names()))
    check("Intruder and the extension's own requests are not", "Backbone.js" not in names())

    print("table")
    r = ext.table.getColumnModel().getColumn(1).getCellRenderer()   # Component, after Severity
    for text in (u"<html><img src=http://evil.test/x.png>" + "x" * 40, u"Caf\u00e9 \u2603"):
        c = r.getTableCellRendererComponent(ext.table, text, False, False, 0, 0)
        check("%r is drawn as plain text" % text[:12], c.getText() == text
              and c.getClientProperty(BasicHTML.propertyKey) is None
              and not (c.getToolTipText() or "").startswith("<html"))

    print("full queue")
    gate, started, real = threading.Event(), threading.Event(), ext._analyze

    def slow(*a, **k):
        started.set()
        gate.wait(30)
        return real(*a, **k)

    ext._analyze = slow
    seen(msg("https://app.test/hold.js", "script", "var x;"))
    started.wait(10)
    t0 = time.time()
    for i in range(205):
        seen(msg("https://app.test/q/%d.js" % i, "script",
                 "/*! Knockout v3.4.0 */" if i == 0 else "var x;"))
    check("the proxy is not blocked", time.time() - t0 < 20 and ext.dropped == 5)
    check("a dropped response does not count as seen",
          "https://app.test/q/0.js" not in ext.seen_urls and "https://app.test/q/9.js" in ext.seen_urls)
    gate.set()
    ext._analyze = real
    wait_for(lambda: ext.queue.empty())
    cb.history = [msg("https://app.test/q/0.js", "script", "/*! Knockout v3.4.0 */")]
    ext._import(True)
    check("an import analyses it", wait_for(lambda: "Knockout" in names()))

    print("active scan")
    cb.site = {
        "https://app.test/": (200, "html", '<script src=/noquote.js></script><a href="/logout">x</a>'
                              '<a href="/away">y</a>', ()),
        "https://app.test/noquote.js": (200, "script", "/*! Backbone.js 1.1.0 */", ()),
        "https://app.test/asset-manifest.json": (
            200, "json", '{"files":{"742.chunk.js":"/static/742.a9.js"}}', ()),
        "https://app.test/static/742.a9.js": (200, "script", 'lodash stuff; q.VERSION="4.17.15";', ()),
        "https://app.test/away": (302, "html", "", ["Location: https://other.test/x"]),
    }
    ext.cb_scope.setSelected(True)
    ext.on_start_active(None, "https://app.test")
    check("it finishes", wait_for(lambda: "active scan done" in log(), 60))
    paths = [p for h, p, _r in cb.requests]
    check("a script with an unquoted src is fetched", "/noquote.js" in paths and "Backbone.js" in names())
    check("manifest values are fetched, keys are not",
          "/static/742.a9.js" in paths and "/742.chunk.js" not in paths)
    check("a library only the scan reached gets its OSV advisory",
          [v["cve"] for v in names().get("Lodash", {"vulns": []})["vulns"]] == ["CVE-2020-8203"])
    check("logout is not requested", "/logout" not in paths)
    check("an out-of-scope redirect is not followed", "other.test" not in [h for h, _p, _r in cb.requests])
    check("the captured session is sent", "Cookie: s=live" in cb.requests[0][2])
    check("Burp's cookie jar is the fallback", "Cookie: sid=fromjar" in
          String(ext._build_request(URL("https://jar.test/"))).toString())
    ext.cb_scope.setSelected(False)

    print("hosts, menu and diagnostics")
    plain = msg("https://plain.test/a.js", "script", "/*! Swiper 5.0.0 */")
    odd = msg("http://odd.test/b.js", "script", "var x;")
    odd.svc = Service("odd.test", 8080, "http")
    cb.history = [plain, odd, plain]
    ext._refresh_hosts()
    box = lambda: [ext.host_box.getItemAt(i) for i in range(ext.host_box.getItemCount())]
    check("the host list has each host once, ports only when unusual",
          wait_for(lambda: box() == ["https://plain.test", "http://odd.test:8080"]))

    class Invocation(object):
        def getSelectedMessages(self):
            return [odd, plain]

    started_on = []
    real_start, ext.on_start_active = ext.on_start_active, lambda e, base=None: started_on.append(base)
    ext._active_from_menu(Invocation())
    ext.on_start_active = real_start
    check("the menu starts an active scan of the first message's host", started_on == ["http://odd.test:8080"])
    ext._scan_selected(Invocation())
    check("the menu analyses what is selected", "queued 2 selected response(s)" in log()
          and wait_for(lambda: "Swiper" in names()))
    ext.on_diagnostics(None)
    check("diagnostics run to the end", wait_for(lambda: "--- end ---" in log())
          and "proxy history items : 3" in log() and "JS/HTML/CSS/JSON    : 3" in log()
          and "sample: https://plain.test/a.js [script]" in log())
    ext.on_selftest(None)
    check("the self-test button reports", wait_for(lambda: "detection matches the CLI exactly" in log(), 60))

    print("exports and sync")
    for handler, ext_name in ((ext.on_export_csv, "csv"), (ext.on_export_md, "md"),
                              (ext.on_export_sbom, "cdx.json")):
        out = os.path.join(tmp, "out." + ext_name)
        ext._choose_save = lambda *a: out
        handler(None)
        with open(out) as f:
            text = f.read()
        check("%s has the findings" % ext_name, "jQuery" in text and "1.12.4" in text)
    bom = json.loads(text)
    check("the SBOM is CycloneDX with package URLs", bom["bomFormat"] == "CycloneDX"
          and "pkg:npm/jquery@1.12.4" in [c.get("purl") for c in bom["components"]])
    ext._sync_set(True)
    token = cb.settings["sync_token"]

    def get(tok, host="127.0.0.1", method="GET"):
        c = httplib.HTTPConnection("127.0.0.1", jb.SYNC_PORT, timeout=10)
        c.request(method, "/v1/findings", headers={"Host": host, "X-Jsinv-Token": tok})
        resp = c.getresponse()
        return resp.status, resp.read()

    status, body = get(token)
    check("sync serves the findings to a paired browser", status == 200
          and "jQuery" in [x["component"] for x in json.loads(body)["rows"]])
    check("sync refuses a wrong token, a foreign Host and POST",
          (get("0" * 36)[0], get(token, "evil.test")[0], get(token, method="POST")[0]) == (401, 403, 405))

    print("engine and unload")
    ok, bad, _lines = core.run_selftest()
    check("engine self-test on Jython: %d checks" % ok, ok > 100 and not bad)
    ext.extensionUnloaded()
    try:
        get(token)
        closed = False
    except Exception:
        closed = True
    check("unload closes the sync port", closed)
    check("nothing went wrong on the way", "[!] worker" not in log() and "[!] ui" not in log()
          and "[!] passive" not in log() and "[!] discover" not in log())
    shutil.rmtree(tmp, True)
    print("%d passed, %d failed" % (passed[0], len(failed)))
    if failed:
        print(log())
    os._exit(1 if failed else 0)


main()
