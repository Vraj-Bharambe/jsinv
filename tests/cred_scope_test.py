"""The CLI's --cookie and -H credentials reach only the hosts the user named.

Two local servers: the target links a script on another host and redirects to it.
The other host must never see the cookie, Authorization or a custom -H header,
whether the CLI runs on requests or on plain urllib (no dependencies installed).

    python3 tests/cred_scope_test.py
"""
import json
import os
import subprocess
import sys
import threading

try:
    import socketserver
    from http.server import BaseHTTPRequestHandler
except ImportError:  # pragma: no cover - Python 2 is not supported by the CLI
    raise SystemExit("needs Python 3")

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, "..", "jsinv.py")
SECRETS = {"cookie": "session=SECRET123", "authorization": "Bearer TOKEN456",
           "x-api-key": "KEY789"}


def serve(handler):
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def run(mode):
    seen = {"target": [], "other": []}

    class Other(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen["other"].append({k: self.headers.get(k) for k in SECRETS})
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.end_headers()
            self.wfile.write(b"/*! jQuery v1.12.4 */")

    other = serve(Other)
    # "localhost" and "127.0.0.1" are different hosts to the CLI: the other site.
    off = "http://localhost:%d" % other.server_address[1]

    class Target(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            seen["target"].append({k: self.headers.get(k) for k in SECRETS})
            if self.path == "/":
                body = ('<html><script src="%s/cdn/lib.js"></script>'
                        '<a href="/go">go</a></html>' % off).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/go":
                self.send_response(302)
                self.send_header("Location", off + "/landing")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

    target = serve(Target)
    url = "http://127.0.0.1:%d/" % target.server_address[1]
    block = "import sys; sys.modules['requests'] = None; " if mode == "urllib" else ""
    code = (block + "import runpy, sys; sys.argv = %r; runpy.run_path(%r, run_name='__main__')"
            % (["jsinv.py", "-u", url, "--cookie", SECRETS["cookie"],
                "-H", "Authorization: " + SECRETS["authorization"],
                "-H", "X-Api-Key: " + SECRETS["x-api-key"]], CLI))
    subprocess.run([sys.executable, "-c", code], cwd=HERE, capture_output=True, timeout=120)
    target.shutdown()
    other.shutdown()
    return seen


def main():
    try:
        import requests  # noqa: F401
        modes = ("urllib", "requests")
    except Exception:
        modes = ("urllib",)
    failed = 0
    for mode in modes:
        seen = run(mode)
        leaked = [h for h in seen["other"] if any(h.values())]
        got_creds = any(all(h.get(k) == v for k, v in SECRETS.items()) for h in seen["target"])
        for name, ok in (("%s: other host got requests" % mode, len(seen["other"]) > 0),
                         ("%s: target still gets the credentials" % mode, got_creds),
                         ("%s: no credential reached the other host" % mode, not leaked)):
            print("  %s  %s" % ("ok  " if ok else "FAIL", name))
            if not ok:
                failed += 1
                if leaked:
                    print("        leaked: %s" % json.dumps(leaked[:3]))
    print("%d passed, %d failed" % (3 * len(modes) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
