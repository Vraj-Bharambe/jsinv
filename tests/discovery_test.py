"""Link discovery: what the CLI and the Python Burp extension request next.

Both walk the same pages, so the same body must give the same links except where
a case below says otherwise. Pins behaviour: a change here changes the requests
an engagement sends.

    python3 tests/discovery_test.py
"""
import os
import sys
from urllib.parse import urljoin

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import jsinv  # noqa: E402
import jsinv_burp  # noqa: E402

BASE = "https://t.example/app/"
passed = failed = 0


def check(name, got, want):
    global passed, failed
    if got == want:
        passed += 1
    else:
        failed += 1
        print("FAIL %s\n  got:  %r\n  want: %r" % (name, got, want))


PAGE = ("<script src=/a.js></script><script src='/b.js'></script><link href=\"/c.css\">"
        "<a href=/next>n</a><script>import('./lazy.js')</script>")
JS = ('import x from "./es"; import "side.css"; export * from "./re"; export {y} from "./named";'
      'import("./dyn"); require("./req"); require("lodash"); importScripts("/sw-dep.js");'
      'new Worker("/w.js"); new SharedWorker("/sw.js"); var s="chunk/1.js?v=2", d="data:x.js";'
      "\n//# sourceMappingURL=app.js.map")
JS_LINKS = {"./es", "side.css", "./dyn", "./req", "/sw-dep.js", "/w.js", "/sw.js",
            "chunk/1.js?v=2", "app.js.map"}

# ---------------------------------------------------------------- links
check("html, cli", jsinv.extract_links(PAGE, "html"),
      {"/a.js", "/b.js", "/c.css", "/next", "./lazy.js"})
check("html, cli, --no-crawl-pages", jsinv.extract_links(PAGE, "html", False),
      {"/a.js", "/b.js", "/c.css", "./lazy.js"})
check("html, burp", jsinv_burp.extract_links(PAGE, "html"),
      {"/a.js", "/b.js", "/c.css", "/next", "./lazy.js"})
# Only the CLI follows "export ... from" without an extension; neither Burp build does.
check("js, cli", jsinv.extract_links(JS, "js"), JS_LINKS | {"./re", "./named"})
check("js, burp", jsinv_burp.extract_links(JS, "js"), JS_LINKS)
check("css, cli", jsinv.extract_links('@import url("x.css"); a{b:url(i.png)} c{d:url(y.js)}', "css"),
      {"x.css", "y.js"})
check("other, cli", jsinv.extract_links('"z.js"\n//# sourceMappingURL=z.map', "other"), {"z.map"})
for name, mod in (("cli", jsinv), ("burp", jsinv_burp)):
    check("valid json adds nothing, " + name, mod.extract_links('{"a.js":"/b.js"}', "json"), set())
    check("broken json is swept, " + name, mod.extract_links('{"aa.js":"/b.js"', "json"),
          {"aa.js", "/b.js"})
    check("inline source map, " + name,
          mod.extract_links("//# sourceMappingURL=data:application/json;base64,e30=", "js"), set())
    check("empty, " + name, mod.extract_links("", "js"), set())

    # -------------------------------------------------------------- manifests
    check("manifest values, not keys, " + name, mod.extract_manifest_assets(
        '{"files":{"k.js":"/v.js"},"list":["/w.CSS?x","/no.png",3,null]}'), {"/v.js", "/w.CSS?x"})
    check("manifest in a script, " + name, mod.extract_manifest_assets(
        'precache([{url:"/p.js"},{url:\'/q.map?r=1\'}])'), {"/p.js", "/q.map?r=1"})
    check("empty manifest, " + name, mod.extract_manifest_assets(""), set())

# ---------------------------------------------------------------- webpack chunk maps
HASHED = '__webpack_require__.p="/s/";u={1:"aaaaaaaa",2:"bbbbbbbb"}'
NAMED = 'webpack;n={1:"admin",2:"lib.js"}'
TWO = 'webpack;n={1:"admin",2:"report"};h={1:"aaaaaaaa",2:"bbbbbbbb"}'
RAW = {
    "hashed": (HASHED, {p + c for p in ("/", "/s/") for c in (
        "1.aaaaaaaa.js", "2.bbbbbbbb.js", "static/js/1.aaaaaaaa.chunk.js",
        "static/js/2.bbbbbbbb.chunk.js")}),
    "named": (NAMED, {"/admin.js", "/js/admin.js", "/lib.js"}),
    "name and hash maps joined": (TWO, {
        "/admin.js", "/js/admin.js", "/report.js", "/js/report.js",
        "/1.aaaaaaaa.js", "/2.bbbbbbbb.js",
        "/static/js/1.aaaaaaaa.chunk.js", "/static/js/2.bbbbbbbb.chunk.js",
        "/admin.aaaaaaaa.js", "/report.bbbbbbbb.js",
        "/static/js/admin.aaaaaaaa.chunk.js", "/static/js/report.bbbbbbbb.chunk.js"}),
    "not webpack": ('n={1:"admin",2:"lib.js"}', set()),
    "empty": ("", set()),
}
for name, (body, want) in sorted(RAW.items()):
    check("chunks, burp: " + name, jsinv_burp.guess_webpack_chunks(body), want)
    check("chunks, cli resolves them: " + name, jsinv.guess_webpack_chunks(body, BASE),
          {urljoin(BASE, p) for p in want})
MANY = "webpack;n={%s}" % ",".join('%d:"c%d"' % (i, i) for i in range(500))
check("chunks, burp: capped", len(jsinv_burp.guess_webpack_chunks(MANY)), 500)
check("chunks, cli: capped", len(jsinv.guess_webpack_chunks(MANY, BASE)), 500)

check("same manifest probes", jsinv.MANIFEST_PATHS, jsinv_burp.MANIFEST_PATHS)
check("manifest probe count", len(jsinv.MANIFEST_PATHS), 16)

# ---------------------------------------------------------------- crawl scope
for target, inside, outside in [
    ("http://[2001:db8::5]:8080/", ["http://[2001:db8::5]/x", "http://[2001:DB8::5]:81/"],
     ["http://[2001:4860::1]/", "http://[2001:db8::6]/", "http://[::1]/"]),
    ("https://app.target.co.in/", ["https://APP.target.co.in:8443/", "https://a.app.target.co.in/",
                                   "https://u:p@app.target.co.in/"],
     ["https://target.co.in/", "https://other.co.in/", "https://app.target.co.in@evil.test/", "http://[bad/"]),
    ("http://127.0.0.1:8080/", ["http://127.0.0.1/"], ["http://127.0.0.2/"]),
]:
    sc = jsinv.Scanner(jsinv.build_parser().parse_args(["-u", target]))
    sc.note_scope(target)
    for u in inside + outside:
        check("scope of %s: %s" % (target, u), sc.in_scope(u), u in inside)

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
