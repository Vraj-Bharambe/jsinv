"""Asset-manifest keys are names, not paths; only values get requested.

    python3 tests/manifest_test.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import jsinv  # noqa: E402

cra = '{"files":{"main.js":"/static/js/main.3f.js","742.chunk.js":"/static/js/742.a9.js"}}'
sw = 'self.__precacheManifest=[{"url":"/static/js/vendor.c8.js"}];'
cases = [(cra, {"/static/js/main.3f.js", "/static/js/742.a9.js"}),
         (sw, {"/static/js/vendor.c8.js"})]
bad = [(want, got) for body, want in cases
       for got in [jsinv.extract_manifest_assets(body)] if got != want]
# the crawler also runs extract_links on every body; on a JSON manifest it must add nothing
links = jsinv.extract_links(cra, "json")
if links:
    bad.append((set(), links))
cases.append(None)
# HTML minifiers drop the quotes around src and href
page = ('<script defer src=/a.js></script><script src="/b.js"></script><link rel=stylesheet href=/c.css>'
        "<script src = '/d.js'></script>")
if jsinv.extract_links(page, "html") != {"/a.js", "/b.js", "/c.css", "/d.js"}:
    bad.append(({"/a.js", "/b.js", "/c.css", "/d.js"}, jsinv.extract_links(page, "html")))
cases.append(None)
for want, got in bad:
    print("FAIL got %s want %s" % (sorted(got), sorted(want)))
print("%d passed, %d failed" % (len(cases) - len(bad), len(bad)))
sys.exit(1 if bad else 0)
