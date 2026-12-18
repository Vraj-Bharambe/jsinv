# -*- coding: utf-8 -*-
"""tests/output_test.py - what jsinv writes and what it refuses to request.

Reports are built from text the target controls (a generator meta tag, a
banner), so they are tested as hostile input: CSV must not run formulas and must
survive quotes and line breaks, Markdown must not render links or HTML. The
crawler must not follow links that log out or delete. Python 3 here;
tests/export-test.mjs runs the same checks on the browser extension.

    python tests/output_test.py
"""
from __future__ import print_function

import csv
import io
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import jsinv_core as core  # noqa: E402
import jsinv  # noqa: E402

passed = failed = 0


def check(name, got, want):
    global passed, failed
    if got == want:
        passed += 1
    else:
        failed += 1
        print("FAIL %s\n  got:  %r\n  want: %r" % (name, got, want))


# ---------------------------------------------------------------- CSV cells
for value, want in [
    (u"=HYPERLINK(\"http://x\")", u"'=HYPERLINK(\"http://x\")"),
    (u"+1", u"'+1"), (u"-cmd", u"'-cmd"), (u"@SUM(A1)", u"'@SUM(A1)"),
    (u"\tx", u"'\tx"), (u"-", u"-"), (u"jquery", u"jquery"), (5, 5), (u"", u""),
]:
    check("csv_safe %r" % (value,), core.csv_safe(value), want)

line = core.csv_line([u"=x", u'a,"b"', u"line\r\nbreak", 5, u" pad"])
check("csv_line quoting", line, u'\'=x,"a,""b""","line\r\nbreak",5," pad"')

rows = [{
    "component": u"Ünïcode, \"CMS\"", "version": u"=1+1", "confidence": "high",
    "methods": set(["meta-generator"]), "origins": set(["passive"]),
    "vulns": [], "hit_count": 1,
    "locations": [{"file": u"https://t.example/a,b.html", "line": 3, "col": 1,
                   "evidence": u"He said \"hi\"\r\nnext", "method": "meta-generator"}],
}]
doc = core.csv_document(rows)
parsed = list(csv.reader(io.StringIO(doc)))
check("csv round-trip row count", len(parsed), 2)
check("csv component survives quotes and comma", parsed[1][0], u"Ünïcode, \"CMS\"")
check("csv version neutralised", parsed[1][1], u"'=1+1")
check("csv evidence is one line, quotes kept",
      [c for c in parsed[1] if c.startswith(u"He said")], [u"He said \"hi\" next"])
check("csv rows end in CRLF", doc.endswith(u"\r\n"), True)

# ---------------------------------------------------------------- Markdown
check("md_text escapes", core.md_text(u"a*b_[c](http://x)#<img src=x>|`"),
      u"a\\*b\\_\\[c\\](http://x)\\#&lt;img src=x&gt;/'")
md = core.render_markdown(rows, [("Vulnerability data", core.describe_databases(core.VulnStore()))])
check("md has no raw <", u"<" in md.replace(u"&lt;", u""), False)
check("md says no database", u"none loaded" in md, True)

# ---------------------------------------------------------------- unsafe links
for url, want in [
    ("https://t.example/logout", True), ("https://t.example/Account/LogOff", True),
    ("https://t.example/x?action=logout", True), ("https://t.example/item/42/remove", True),
    ("https://t.example/oauth/revoke", True), ("https://t.example/session/end-session", True),
    ("https://t.example/user/delete?id=1", True), ("https://t.example/unsubscribe", True),
    ("https://t.example/css/reset.css", False), ("https://t.example/js/delete.js", False),
    ("https://t.example/deleted-scenes.html", False), ("https://t.example/removed-items", False),
    ("https://t.example/signout-callback.js", False), ("https://logout.example/app.js", False),
    ("https://t.example/password/reset", False), ("https://t.example/", False),
    ("https://t.example/users/sign_out.json", True), ("https://t.example/api/item/5/delete.json", True),
    ("https://t.example/data/config.json", False),
]:
    check("is_unsafe_url %s" % url, core.is_unsafe_url(url), want)

# ---------------------------------------------------------------- decoding (CLI)
utf8 = u"Ünïcode CMS".encode("utf-8")
check("999-style fixed-in is blank", core.make_vuln("low", "", "", below="999.999.999")["below"], "")
check("real fixed-in is kept", core.make_vuln("low", "", "", below="3.4.1")["below"], "3.4.1")
check("decode utf-8 without charset", jsinv.decode_body(utf8, "text/html"), u"Ünïcode CMS")
check("decode stated charset", jsinv.decode_body(u"é".encode("latin-1"),
                                                 "text/html; charset=ISO-8859-1"), u"é")
check("decode cp1252 fallback", jsinv.decode_body(b"caf\xe9 \x93q\x94", ""), u"café “q”")
check("decode unknown charset", jsinv.decode_body(utf8, "text/html; charset=x-nope"), u"Ünïcode CMS")

print("%d passed, %d failed" % (passed, failed))
sys.exit(1 if failed else 0)
