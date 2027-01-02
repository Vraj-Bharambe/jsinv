"""The CLI's crawl end to end: a local site, every request it makes, every finding.

Pins the order-independent result of a whole run (which paths are requested, which
are not, what is reported), so the crawler can be restructured without changing
what an engagement sees.

    python3 tests/crawl_test.py
"""
import gzip
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, "..", "jsinv.py")
MAP = json.dumps({"version": 3, "sources": ["webpack:///node_modules/lodash/x.js", "webpack:///src/a.js"],
                  "sourcesContent": ["/*! Backbone.js 1.1.0 */", "var a;"]})
HTML, JS, JSON = "text/html", "application/javascript", "application/json"
# path -> (status, type, body, location)
SITE = {
    "/": (200, HTML, '<script src=/app.js></script><a href="/logout">x</a><a href="/away">y</a>'
          '<a href="/page2">p</a>\n<script>/*! jQuery v1.12.4 */ var inline_script_long_enough = 1;</script>'
          '<script id="__NEXT_DATA__">{"buildId":"b1"}</script><img src="/i.png">', None),
    "/app.js": (200, JS, '/*! Vue.js v2.6.14 */\nimport("./lazy.js");webpack;n={1:"admin",2:"report"}'
                         "\n//# sourceMappingURL=app.js.map", None),
    "/app.js.map": (200, JSON, MAP, None),
    "/lazy.js": (200, JS, "/*! Knockout v3.4.0 */", None),
    "/admin.js": (200, JS, "/*! DOMPurify 2.0.8 */", None),
    "/away": (302, HTML, "<script>/*! Moment v2.1.0 */</script>", "/sso"),
    "/sso": (200, HTML, '<script>window.location.href = "/portal";</script>', None),
    "/portal": (200, HTML, '<meta name="generator" content="WordPress 6.4.2">', None),
    "/page2": (200, HTML, '<script>top.location="http://localhost:1/off";</script>', None),
    "/asset-manifest.json": (200, JSON, '{"files":{"k.js":"/chunk/1.js"}}', None),
    "/chunk/1.js": (200, JS, "/*! Swiper 5.0.0 */", None),
    "/_next/static/b1/_buildManifest.js": (200, JS, "/*! Axios v0.19.0 */", None),
}
passed = failed = 0


def check(name, got, want):
    global passed, failed
    if got == want:
        passed += 1
    else:
        failed += 1
        print("FAIL %s\n  got:  %r\n  want: %r" % (name, got, want))


def crawl(mode, *extra):
    hits = []

    class Site(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            hits.append(self.path)
            status, ctype, body, location = SITE.get(self.path, (404, HTML, "", None))
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            if location:
                self.send_header("Location", location)
            body = body.encode()
            if self.path == "/app.js" and "gzip" in self.headers.get("Accept-Encoding", ""):
                self.send_header("Content-Encoding", "gzip")
                body = gzip.compress(body)
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % srv.server_address[1]
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "inv.json")
        # cwd=tmp: a retire.js database lying beside the script must not change the result
        block = "sys.modules['requests'] = None; " if mode == "urllib" else ""
        code = ("import runpy, sys; %ssys.argv = %r; runpy.run_path(%r, run_name='__main__')"
                % (block, ["jsinv.py", "-u", base + "/", "--json", out, *extra], CLI))
        run = subprocess.run([sys.executable, "-c", code],
                             cwd=tmp, capture_output=True, text=True, timeout=120)
        with open(out, encoding="utf-8") as f:
            data = json.loads(f.read().replace(base, "BASE"))
    srv.shutdown()
    return sorted(hits), data, run.stdout.replace(base, "BASE"), run.returncode


def found(data):
    return {"%s %s" % (c["component"], c["version"]) for c in data["components"]
            if not c["component"].startswith("Server:")}


MANIFESTS = {"/.vite/manifest.json", "/asset-manifest.json", "/assets/manifest.json", "/build-manifest.json",
             "/build/manifest.json", "/dist/.vite/manifest.json", "/manifest.json", "/mix-manifest.json",
             "/precache-manifest.js", "/rev-manifest.json", "/service-worker.js", "/serviceworker.js",
             "/static/asset-manifest.json", "/static/js/manifest.json", "/sw.js", "/webpack-assets.json"}
NEXT = {"/_next/static/b1/_buildManifest.js", "/_next/static/b1/_ssgManifest.js"}
SCRIPTS = {"/app.js", "/lazy.js", "/admin.js", "/js/admin.js", "/report.js", "/js/report.js",
           "/chunk/1.js"} | NEXT
# The CLI runs on requests, or on plain urllib where that is not installed.
try:
    import requests  # noqa: F401
    MODES = ("urllib", "requests")
except ImportError:
    MODES = ("urllib",)
for mode in MODES:
    hits, data, text, code = crawl(mode, "--guess-chunks")
    asked = set(hits)
    check(mode + ": exit code", code, 0)
    # every script gets a blind .map probe; /logout and /i.png are never requested
    check(mode + ": requests", asked, {"/", "/away", "/sso", "/portal", "/page2"} | MANIFESTS | SCRIPTS
          | {p + ".map" for p in SCRIPTS})
    check(mode + ": components", found(data), {
        "Axios 0.19.0", "Backbone.js 1.1.0", "DOMPurify 2.0.8", "Knockout 3.4.0", "Lodash ", "Moment.js 2.1.0",
        "Next.js ", "Swiper 5.0.0", "Vue.js 2.6.14", "WordPress 6.4.2", "jQuery 1.12.4"})
    check(mode + ": redirect chains", {(r["from"], str(r["status"]), r["to"]) for r in data["redirect_chains"]}, {
        ("BASE/away", "302", "BASE/sso"), ("BASE/away", "200", "BASE/sso"),
        ("BASE/sso", "client", "BASE/portal"), ("BASE/page2", "client", "http://localhost:1/off")})
    check(mode + ": a 404 is an answer, a refused connection is not", "1 request(s) got no response" in text, True)
    check(mode + ": a skipped link is reported", "BASE/logout" in text, True)
    inline = [loc["line"] for c in data["components"] if c["component"] == "jQuery"
              for loc in c["locations"] if "[inline script #2]" in loc["file"]]
    check(mode + ": inline script findings carry the page's line", set(inline), {2})

    hits, data, text, code = crawl(mode, "--no-probe-maps", "--no-manifests",
                                   "--no-client-redirects", "--no-crawl-pages")
    check(mode + ": switches off: requests", set(hits), {"/", "/app.js", "/app.js.map", "/lazy.js"} | NEXT)
    check(mode + ": switches off: no redirects followed", data["redirect_chains"], [])

    # The test site plays the proxy: a proxy is asked for absolute URLs, of any host.
    hits = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), type("Proxy", (BaseHTTPRequestHandler,), {
        "log_message": lambda self, *a: None,
        "do_GET": lambda self: (hits.append(self.path), self.send_error(404))}))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    block = "sys.modules['requests'] = None; " if mode == "urllib" else ""
    argv = ["jsinv.py", "-u", "http://target.test/", "--no-manifests",
            "--proxy", "http://127.0.0.1:%d" % srv.server_address[1]]
    subprocess.run([sys.executable, "-c", "import runpy, sys; %ssys.argv = %r; runpy.run_path(%r, run_name='__main__')"
                    % (block, argv, CLI)], capture_output=True, timeout=120)
    srv.shutdown()
    check(mode + ": --proxy is used", hits, ["http://target.test/"])

# A target that never answers must not read as a clean result.
run = subprocess.run([sys.executable, CLI, "-u", "http://127.0.0.1:1/", "--no-manifests"],
                     capture_output=True, text=True, timeout=120)
check("dead target: exit code 3, and it says so",
      (run.returncode, "never answered" in run.stdout, "1 request(s) got no response" in run.stdout),
      (3, True, True))

with tempfile.TemporaryDirectory() as tmp:
    with open(os.path.join(tmp, "a.js"), "w") as f:
        f.write("/*! Vue.js v2.6.14 */ needle")
    run = subprocess.run([sys.executable, CLI, "-d", tmp, "--grep", "needle", "--scan-bytes", "25"],
                         cwd=tmp, capture_output=True, text=True, timeout=120)
check("local folder: finding, --grep hit and cut-file warning",
      (run.returncode, "Vue.js" in run.stdout, "--grep MATCHES - 1" in run.stdout,
       "larger than --scan-bytes" in run.stdout), (0, True, True, True))

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
