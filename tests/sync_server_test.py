"""Burp -> browser sync endpoint, run outside Burp: the Jython server
(jsinv_burp.SyncServer) and, when the jar is built, the Montoya one
(burp/.../SyncServer.java). Both must refuse exactly the same things.

The endpoint is a trust boundary: any web page can send requests to 127.0.0.1,
so every refusal below is a security property, not a nicety.

    python3 tests/sync_server_test.py     (JSINV_JAR: the jar, default burp/build/libs)
"""
import json
import os
import subprocess
import sys

try:
    import http.client as httplib
except ImportError:  # Jython / Python 2
    import httplib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import jsinv_burp as jb  # noqa: E402
import jsinv_core as core  # noqa: E402

PORT = 27859
ROW = {"component": "Lodash", "version": "4.17.15", "confidence": "high",
       "methods": {"signature"}, "origins": {"passive"},
       "locations": [{"file": "https://app.tld/static/main.js", "line": 1,
                      "col": 1, "evidence": "x", "method": "signature"}],
       "vulns": [core.make_vuln("high", "CVE-2020-8203", "Prototype pollution",
                                below="4.17.19")]}


def get(token, path="/v1/findings", host="127.0.0.1:%d" % PORT, method="GET"):
    conn = httplib.HTTPConnection("127.0.0.1", PORT, timeout=5)
    headers = {"Host": host}
    if token:
        headers["X-Jsinv-Token"] = token
    conn.request(method, path, headers=headers)
    resp = conn.getresponse()
    return resp.status, dict((k.lower(), v) for k, v in resp.getheaders()), resp.read()


HERE = os.path.dirname(os.path.abspath(__file__))
JAR = os.environ.get("JSINV_JAR") or os.path.join(HERE, "..", "burp", "build", "libs", "jsinv-montoya.jar")


class JavaServer(object):
    """The Montoya extension's SyncServer, started through its test hook."""

    def __init__(self, token):
        self.proc = subprocess.Popen(["java", "-cp", JAR, "jsinv.burp.SyncServer", token, str(PORT)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.code = self.proc.stdout.readline().decode("utf-8").strip().split(" ", 1)[-1]

    def pairing_code(self):
        return self.code

    def stop(self):
        self.proc.stdin.close()
        self.proc.wait(10)


def run(label, start, failed):
    token = jb.new_sync_token()
    wrong = token[:-1] + ("1" if token[-1] == "0" else "0")
    srv = start(token)
    print(label)

    def check(name, ok):
        print("  %s  %s" % ("ok  " if ok else "FAIL", name))
        if not ok:
            failed.append("%s: %s" % (label, name))

    try:
        status, headers, body = get(token)
        rows = json.loads(body.decode("utf-8"))["rows"] if status == 200 else []
        check("paired request gets the findings", status == 200 and rows
              and rows[0]["vulnerabilities"][0]["cve"] == "CVE-2020-8203")
        check("no CORS headers, so web pages cannot read replies",
              not any(k.startswith("access-control") for k in headers))
        check("missing token refused", get(None)[0] == 401)
        check("wrong token refused", get(wrong)[0] == 401)
        check("foreign Host refused (DNS rebinding)", get(token, host="evil.tld:%d" % PORT)[0] == 403)
        check("localhost Host accepted", get(token, host="localhost:%d" % PORT)[0] == 200)
        check("unknown path is 404", get(token, path="/v1/other")[0] == 404)
        check("POST refused: read-only", get(token, method="POST")[0] == 405)
        check("pairing code format", srv.pairing_code() == "http://127.0.0.1:%d#%s" % (PORT, token))
    finally:
        srv.stop()


def main():
    failed = []
    run("Jython extension (jsinv_burp.py)", lambda token: jb.SyncServer(
        token, lambda: {"rows": core.rows_to_json([ROW])}, port=PORT).start(), failed)
    servers = 1
    if os.path.isfile(JAR):
        run("Montoya extension (jsinv-montoya.jar)", JavaServer, failed)
        servers = 2
    else:
        print("skip  Montoya extension: %s not built" % os.path.relpath(JAR))
    print("%d passed, %d failed" % (9 * servers - len(failed), len(failed)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
