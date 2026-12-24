#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
jsinv.py - recursive client-side component inventory for web application assessments.

Finds JavaScript libraries, frameworks and SDKs with versions, file paths and
line:column, across files that ordinary scanners miss: lazily loaded chunks,
sourcemap contents, unbundled node_modules, service-worker precache manifests.

All detection logic lives in jsinv_core.py. The browser and Burp extensions are
ports of it, held to it by generated rules and tests/engine-parity.mjs.

INPUTS (combine freely)
  -u URL              crawl a live target
  --har FILE          replay a HAR export (Burp/Chrome) - uses the captured bodies
  --browser-json FILE output of jsinv-collect.js run in the browser console; brings
                      runtime-only versions (what Wappalyzer reads off live objects)
                      and seeds the crawl with every resource the browser fetched
  -d DIR              scan a local directory (downloaded webroot, unpacked bundle)

QUICK START
  python3 jsinv.py --selftest                      # verify detection is sane
  python3 jsinv.py -u https://target.tld/ --md inv.md --log crawl.log
  python3 jsinv.py -u https://target.tld/ --proxy http://127.0.0.1:8080 \
      -H "Cookie: SESSION=..." --guess-chunks --md inv.md --csv inv.csv

Only run this against systems you are authorised to test.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import io
import json
import os
import re
import shutil
import sys
import threading
import time
from urllib.parse import urljoin, urlparse, urldefrag

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import jsinv_core as core
except ImportError:
    sys.stderr.write("ERROR: jsinv_core.py must sit next to this script.\n")
    raise

try:
    import requests
    import urllib3
    urllib3.disable_warnings()
    HAVE_REQUESTS = True
except Exception:
    HAVE_REQUESTS = False
import ssl              # noqa: E402
import urllib.request   # noqa: E402  (_CredRedirect needs it either way)

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0 Safari/537.36")
TEXT_EXT = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".css", ".html", ".htm",
            ".json", ".map", ".txt", ".xml", ".vue", ".svelte")
SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
            ".ttf", ".eot", ".mp4", ".webm", ".pdf", ".zip", ".gz")

LOG_FH = None


def log(msg):
    """Crawl trace. Goes to --log file if given, else stderr. Never stdout, so it
    can never interleave with the report when the user pipes output."""
    (LOG_FH or sys.stderr).write(msg + "\n")
    (LOG_FH or sys.stderr).flush()


# --------------------------------------------------------------------------- discovery
# Quotes are optional in HTML, and minifiers drop them: <script src=/app.js>.
_ATTR = r'\s*=\s*(?:(["\'])(.*?)\1|([^\s"\'>]+))'
RE_SCRIPT_SRC = re.compile(r'<script\b[^>]*?\bsrc' + _ATTR, re.I | re.S)
RE_SCRIPT_BLOCK = re.compile(r'<script\b([^>]*)>(.*?)</script\s*>', re.I | re.S)
RE_LINK_HREF = re.compile(r'<link\b[^>]*?\bhref' + _ATTR, re.I | re.S)
RE_A_HREF = re.compile(r'<a\b[^>]*?\bhref' + _ATTR, re.I | re.S)
RE_ES_IMPORT = re.compile(r'\bimport\s+(?:[\w*{}$,\s]+?\s+from\s+)?["\']([^"\']{1,400})["\']')
RE_EXPORT_FROM = re.compile(r'\bexport\s+(?:\*|\{[^}]{0,400}\})\s*(?:as\s+[\w$]+\s+)?from\s+["\']([^"\']{1,400})["\']')
RE_DYN_IMPORT = re.compile(r'\bimport\s*\(\s*["\']([^"\']{1,400})["\']\s*\)')
RE_REQUIRE = re.compile(r'\brequire\s*\(\s*["\']([^"\']{1,400})["\']\s*\)')
RE_IMPORTSCRIPTS = re.compile(r'\bimportScripts\s*\(\s*["\']([^"\']{1,400})["\']')
RE_WORKER = re.compile(r'\bnew\s+(?:Shared)?Worker\s*\(\s*["\']([^"\']{1,400})["\']')
RE_STR_ASSET = re.compile(
    r'["\'`]([^"\'`\s<>()]{2,300}?\.(?:m?js|cjs|css|json|wasm|map)(?:\?[^"\'`\s<>()]{0,120})?)["\'`]', re.I)
RE_CSS_URL = re.compile(r'url\(\s*["\']?([^"\')]+)["\']?\s*\)', re.I)
RE_PUBLIC_PATH = re.compile(r'\.p\s*=\s*["\']([^"\']{0,200})["\']')
RE_MAP_LITERAL = re.compile(
    r'\{((?:\s*(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\'|\d{1,6})\s*:\s*'
    r'(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\')\s*,){1,}\s*'
    r'(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\'|\d{1,6})\s*:\s*'
    r'(?:"[^"\n]{1,120}"|\'[^\'\n]{1,120}\')\s*)\}')
RE_MAP_PAIR = re.compile(
    r'(?:"([^"\n]{1,120})"|\'([^\'\n]{1,120})\'|(\d{1,6}))\s*:\s*(?:"([^"\n]{1,120})"|\'([^\'\n]{1,120})\')')
RE_NEXT_BUILDID = re.compile(r'"buildId"\s*:\s*"([\w\-]{1,60})"')

# Files that enumerate everything an app can load, including routes never visited.
MANIFEST_PATHS = [
    "/asset-manifest.json", "/build-manifest.json", "/manifest.json",
    "/static/asset-manifest.json", "/static/js/manifest.json", "/assets/manifest.json",
    "/precache-manifest.js", "/sw.js", "/service-worker.js", "/serviceworker.js",
    "/mix-manifest.json", "/rev-manifest.json", "/webpack-assets.json",
    "/.vite/manifest.json", "/dist/.vite/manifest.json", "/build/manifest.json",
]


def guess_kind(url, ctype=""):
    p = urlparse(url).path.lower() if "://" in url else url.lower()
    ctype = (ctype or "").lower()
    if p.endswith(".map") or "sourcemap" in ctype:
        return "map"
    if p.endswith((".js", ".mjs", ".cjs", ".jsx")) or "javascript" in ctype or "ecmascript" in ctype:
        return "js"
    if p.endswith(".css") or "text/css" in ctype:
        return "css"
    if p.endswith(".json") or "application/json" in ctype:
        return "json"
    if p.endswith((".html", ".htm", "/")) or "text/html" in ctype or p == "":
        return "html"
    return "other"


def extract_links(body, kind, crawl_pages=True):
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
        for rx in (RE_SCRIPT_SRC, RE_LINK_HREF) + ((RE_A_HREF,) if crawl_pages else ()):
            for m in rx.finditer(body):
                links.add(m.group(2) or m.group(3) or "")
    if kind in ("js", "html", "json", "map"):
        for rx in (RE_ES_IMPORT, RE_EXPORT_FROM, RE_DYN_IMPORT, RE_REQUIRE,
                   RE_IMPORTSCRIPTS, RE_WORKER):
            for m in rx.finditer(body):
                t = m.group(1)
                if t.startswith((".", "/", "http:", "https:", "//")) or t.endswith((".js", ".mjs", ".css")):
                    links.add(t)
        for m in RE_STR_ASSET.finditer(body):
            if not m.group(1).startswith("data:"):
                links.add(m.group(1))
    if kind == "css":
        for m in RE_CSS_URL.finditer(body):
            if m.group(1).lower().endswith((".js", ".css", ".json")):
                links.add(m.group(1))
    m = core.RE_SOURCEMAP.search(body)
    if m and not m.group(1).startswith("data:"):
        links.add(m.group(1))
    return links


def extract_manifest_assets(body):
    """Asset paths from an asset-manifest, precache manifest or service worker."""
    out = set()
    if not body:
        return out
    try:
        data = json.loads(body)
        stack = [data]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)
            elif isinstance(cur, str) and re.search(r'\.(?:m?js|css|json|map)(?:\?|$)', cur, re.I):
                out.add(cur)
        return out  # JSON keys are names ("742.chunk.js"), not paths: skip the sweep
    except Exception:
        pass
    for m in re.finditer(r'["\']([^"\']{2,300}?\.(?:m?js|css|json|map)(?:\?[^"\']{0,80})?)["\']', body):
        out.add(m.group(1))
    return out


def guess_webpack_chunks(body, base_url, limit=500):
    """Rebuild lazily loaded chunk URLs from the webpack runtime's id->name/hash maps."""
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
            hashish = sum(1 for v in vals if re.fullmatch(r'[0-9a-f]{8,32}', v)) > len(vals) * 0.6
            for k, v in pairs.items():
                if hashish:
                    cands.add(urljoin(base_url, pub + "%s.%s.js" % (k, v)))
                    cands.add(urljoin(base_url, pub + "static/js/%s.%s.chunk.js" % (k, v)))
                elif v.lower().endswith((".js", ".mjs")):
                    cands.add(urljoin(base_url, pub + v))
                else:
                    cands.add(urljoin(base_url, pub + v + ".js"))
                    cands.add(urljoin(base_url, pub + "js/" + v + ".js"))
        for a in maps:
            for b in maps:
                if a is b:
                    continue
                shared = set(a) & set(b)
                if len(shared) < 2:
                    continue
                for k in list(shared)[:200]:
                    if re.fullmatch(r'[0-9a-f]{8,32}', b[k]) and not re.fullmatch(r'[0-9a-f]{8,32}', a[k]):
                        cands.add(urljoin(base_url, pub + "static/js/%s.%s.chunk.js" % (a[k], b[k])))
                        cands.add(urljoin(base_url, pub + "%s.%s.js" % (a[k], b[k])))
    return set(list(cands)[:limit])


# --------------------------------------------------------------------------- fetching
RE_CHARSET = re.compile(r'charset\s*=\s*["\']?([\w.:-]+)', re.I)


def decode_body(raw, content_type=""):
    """Bytes to text. A charset the server states wins; otherwise UTF-8 (what the
    modern web serves), then cp1252. requests assumes ISO-8859-1 for any text/*
    response without a charset, which turned "Ünïcode CMS" into "Ãœnïcode CMS"."""
    m = RE_CHARSET.search(content_type or "")
    if m:
        try:
            return raw.decode(m.group(1), "replace")
        except LookupError:
            pass
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def host_of(url):
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


class _CredRedirect(urllib.request.HTTPRedirectHandler):
    """urllib copies every header onto the redirected request, to any host. Drop
    the user's credentials when a redirect leaves the host they were sent to."""
    cred_names = ()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)
        if new is not None and host_of(newurl) != host_of(req.full_url):
            for k in list(new.headers):
                if k.lower() in self.cred_names:
                    del new.headers[k]
        return new


if HAVE_REQUESTS:
    class _CredSession(requests.Session):
        """requests drops Cookie and Authorization on a cross-host redirect, but
        keeps other headers (-H "X-Api-Key: ..."). Drop all the user's."""
        cred_names = ()

        def rebuild_auth(self, prepared_request, response):
            requests.Session.rebuild_auth(self, prepared_request, response)
            if host_of(prepared_request.url) != host_of(response.request.url):
                for k in list(prepared_request.headers):
                    if k.lower() in self.cred_names:
                        del prepared_request.headers[k]


class Fetcher:
    def __init__(self, args):
        self.args = args
        self.failures = []           # (url, error): requests that got no response
        self.lock = threading.Lock()
        headers = {"User-Agent": args.user_agent, "Accept": "*/*",
                   "Accept-Language": "en-US,en;q=0.9",
                   # keep bodies greppable; a brotli body would be binary noise
                   "Accept-Encoding": "gzip, deflate"}
        # -H and --cookie are the user's credentials. They go only to the hosts the
        # user named (-u, --urls-file, --browser-json): never to a CDN script, a
        # redirect target or a host a redirect widened the crawl scope to.
        self.creds = {}
        for h in args.header or []:
            if ":" in h:
                k, v = h.split(":", 1)
                self.creds[k.strip()] = v.strip()
        if args.cookie:
            self.creds["Cookie"] = args.cookie
        self.cred_names = tuple(k.lower() for k in self.creds)
        self.cred_hosts = set()      # filled by Scanner from the user's targets
        self.headers = headers
        if HAVE_REQUESTS:
            self.s = _CredSession()
            self.s.cred_names = self.cred_names
            self.s.headers.update(headers)
            self.s.verify = args.verify
            if args.proxy:
                self.s.proxies = {"http": args.proxy, "https": args.proxy}

    def get(self, url):
        """Returns (status, headers, body, final_url, hops).

        hops is the redirect chain as [(url, status, headers, body), ...] for every
        intermediate response. requests swallows those bodies into r.history and the
        previous version threw them away - an SSO interstitial or a framework's
        "loading" page carries its own scripts and must be fingerprinted too.
        """
        if self.args.delay:
            time.sleep(self.args.delay)
        hops = []
        try:
            creds = self.creds if host_of(url) in self.cred_hosts else {}
            if HAVE_REQUESTS:
                r = self.s.get(url, headers=creds, timeout=self.args.timeout,
                               allow_redirects=True, stream=True)
                for h in r.history:
                    try:
                        hops.append((str(h.url), h.status_code,
                                     {k.lower(): v for k, v in h.headers.items()},
                                     decode_body(h.content, h.headers.get("content-type"))
                                     if h.content else ""))
                    except Exception:
                        pass
                raw = r.raw.read(self.args.max_size + 1, decode_content=True)
                return (r.status_code, {k.lower(): v for k, v in r.headers.items()},
                        decode_body(raw, r.headers.get("content-type")), str(r.url), hops)
            ctx = ssl.create_default_context()
            if not self.args.verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(url, headers=dict(self.headers, **creds))
            redirect = _CredRedirect()
            redirect.cred_names = self.cred_names
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), redirect)
            with opener.open(req, timeout=self.args.timeout) as resp:
                raw = resp.read(self.args.max_size + 1)
                return (resp.status, {k.lower(): v for k, v in resp.headers.items()},
                        decode_body(raw, resp.headers.get("content-type")), resp.geturl(), hops)
        except Exception as exc:
            with self.lock:
                self.failures.append((url, str(exc)[:200]))
            if self.args.verbose:
                log("[!] fetch failed  %s  (%s)" % (url, exc))
            return 0, {}, "", url, hops


# --------------------------------------------------------------------------- scanner
class Scanner:
    def __init__(self, args):
        self.args = args
        self.fetcher = Fetcher(args) if not args.dir else None
        self.retire = None
        self.vulndb = core.VulnStore()
        self.findings = {}
        self.assets = []
        self.seen = set()
        self.specifiers = set()
        self.grep_hits = []
        self.redirects = []
        self.truncated = False
        self.oversized = []          # files cut short by --scan-bytes
        self.scopes = set()
        self.unsafe_skipped = set()  # logout / destructive-looking links not requested
        self.fatal = None            # a problem that makes the report meaningless
        self.lock = threading.Lock()
        self.grep_rx = re.compile(args.grep, re.I) if args.grep else None

    # -- bookkeeping ---------------------------------------------------------
    def add(self, findings, origin="static"):
        if not findings:
            return
        with self.lock:
            for f in findings:
                f["origin"] = f.get("origin", origin)
                if len(self.vulndb) and f["version"] and not f["vulns"]:
                    f["vulns"] = self.vulndb.vulns_for(f["component"], f["version"])
                key = (f["component"].lower(), f["version"], f["file"], f["line"],
                       f["col"], f["method"])
                self.findings.setdefault(key, f)

    def in_scope(self, url):
        if self.args.all_domains:
            return True
        try:
            host = urlparse(url).netloc.split("@")[-1].split(":")[0].lower()
        except Exception:
            return False
        if not host:
            return True
        for pat in self.args.allow_domain or []:
            if re.search(pat, host):
                return True
        # Exact host, or a subdomain of one already in scope. The old code took
        # the last two labels as the "registrable domain", which is wrong for
        # every multi-part suffix: a target on target.co.in put the whole of
        # co.in in scope, including unrelated production sites. Getting this
        # right in general needs the public suffix list; staying narrow needs
        # nothing, and --allow-domain widens it deliberately.
        return any(host == s or host.endswith("." + s) for s in self.scopes)

    def should_fetch(self, url, kind):
        if url in self.seen:
            return False
        # Budget counts files actually PROCESSED, not URLs queued: probe and chunk
        # guesses used to burn the whole budget on 404s before the real bundles
        # were reached, which made runs nondeterministic.
        if len(self.assets) >= self.args.max_files:
            self.truncated = True
            return False
        if len(self.seen) >= self.args.max_files * 10:
            self.truncated = True
            return False
        if url.startswith(("data:", "javascript:", "mailto:", "blob:", "#")):
            return False
        if url.split("?")[0].lower().endswith(SKIP_EXT):
            return False
        if kind in ("js", "css", "map", "json"):
            return True                       # assets: allow CDNs, that is the point
        return self.in_scope(url)

    # -- run -----------------------------------------------------------------
    def load_databases(self):
        """Load every database asked for. One that was named on the command line
        and cannot be read stops the run: carrying on would print a report saying
        "0 known-vulnerable" that was never checked against anything."""
        explicit = getattr(self.args, "retire_db_explicit", True)
        for kind, path, label in (("retire", self.args.retire_db, "retire.js DB"),
                                  ("osv", self.args.osv, "OSV data"),
                                  ("snyk", self.args.snyk, "Snyk data")):
            if not path:
                continue
            try:
                if kind == "retire":
                    db = core.RetireDB(path)
                    count = len(db.data)
                else:
                    db = core.OsvDB(path) if kind == "osv" else core.SnykDB(path)
                    count = db.count
                if not count:
                    raise ValueError("no usable records in it")
            except Exception as exc:
                msg = "could not load %s %s: %s" % (label, path, exc)
                if kind == "retire" and not explicit:
                    print("[!] %s (found automatically, skipped)" % msg)
                    continue
                self.fatal = msg
                return False
            if kind == "retire":
                self.retire = db
            self.vulndb.add(kind, db)
            print("[*] %s: %s (%d records)" % (label, path, count))
        return True

    def run(self):
        if not self.load_databases():
            return
        if self.args.signatures:
            added, err = core.load_extra_signatures(self.args.signatures)
            print("[*] extra signatures: %s" % (err or "%d loaded" % added))

        browser_seeds = []
        if self.args.browser_json:
            browser_seeds = self.load_browser_json()
        if self.args.dir:
            self.run_local()
            return

        seeds = []
        for u in self.args.url or []:
            if not u.startswith("http"):
                u = "https://" + u
            seeds.append(u)
        if self.args.urls_file:
            try:
                with io.open(self.args.urls_file, encoding="utf-8", errors="replace") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            seeds.append(line)
            except Exception as exc:
                print("[!] --urls-file: %s" % exc)
        seeds.extend(browser_seeds)

        for u in seeds:
            self.note_scope(u)
            if self.fetcher is not None:
                self.fetcher.cred_hosts.add(host_of(u))

        if self.args.manifests and seeds:
            base = seeds[0]
            root = "%s://%s" % (urlparse(base).scheme, urlparse(base).netloc)
            for p in MANIFEST_PATHS:
                seeds.append(root + p)

        if self.args.har:
            for url, body, ctype in self.load_har(self.args.har):
                self.note_scope(url)
                if body:
                    self.seen.add(url)
                    self.process(url, guess_kind(url, ctype), body, {}, 0)
                else:
                    seeds.append(url)

        queue = []
        for u in seeds:
            u = urldefrag(u)[0]
            if u.startswith("http") and u not in self.seen:
                self.seen.add(u)
                queue.append((u, 0))
        if not queue:
            self.fatal = "nothing to crawl (no usable seed URLs)"
            return
        print("[*] %d seed URLs" % len(queue))

        # One continuous work queue, not a level-synchronous BFS. Submitting a
        # whole depth level and waiting for all of it meant the pool idled at
        # every boundary: with --threads 20 and three slow URLs in a level,
        # seventeen threads sat doing nothing until the slowest one returned.
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.args.threads) as pool:
            pending = set()

            def submit_new(items):
                with self.lock:
                    for u, d in items:
                        if d > self.args.depth and guess_kind(u) == "html":
                            continue
                        if u in self.seen or len(self.seen) >= self.args.max_files * 10:
                            continue
                        self.seen.add(u)
                        pending.add(pool.submit(self.fetch_and_process, u, d))

            for u, d in queue:          # seeds are already in self.seen
                pending.add(pool.submit(self.fetch_and_process, u, d))
            while pending:
                done, pending = concurrent.futures.wait(
                    pending, return_when=concurrent.futures.FIRST_COMPLETED)
                for fut in done:
                    try:
                        submit_new(fut.result() or [])
                    except Exception as exc:
                        log("[!] worker error: %s" % exc)

    def load_browser_json(self):
        """Runtime components and the real resource list captured in the browser."""
        try:
            with io.open(self.args.browser_json, encoding="utf-8", errors="replace") as f:
                data = json.load(f)
        except Exception as exc:
            print("[!] --browser-json %s: %s" % (self.args.browser_json, exc))
            return []
        findings, urls = core.detect_browser_json(data)
        self.add(findings, origin="browser")
        print("[*] browser JSON: %d runtime components, %d resource URLs seeded"
              % (len(findings), len(urls)))
        return urls

    def load_har(self, path):
        out = []
        try:
            with io.open(path, encoding="utf-8", errors="replace") as f:
                har = json.load(f)
        except Exception as exc:
            print("[!] --har %s: %s" % (path, exc))
            return out
        for e in har.get("log", {}).get("entries", []):
            url = e.get("request", {}).get("url", "")
            content = (e.get("response", {}) or {}).get("content", {}) or {}
            text = content.get("text", "") or ""
            if content.get("encoding") == "base64" and text:
                try:
                    text = base64.b64decode(text).decode("utf-8", "replace")
                except Exception:
                    text = ""
            if url:
                out.append((url, text, content.get("mimeType", "")))
        print("[*] HAR: %d entries (%d with cached bodies)"
              % (len(out), sum(1 for _, b, _ in out if b)))
        return out

    def note_scope(self, url):
        """Add a URL's host to the crawl scope. Subdomains of it are in scope."""
        try:
            host = urlparse(url).netloc.split("@")[-1].split(":")[0].lower()
            if not host:
                return None
            with self.lock:
                new = not any(host == s or host.endswith("." + s) for s in self.scopes)
                if new:
                    self.scopes.add(host)
            return host if new else None
        except Exception:
            return None

    def fetch_and_process(self, url, depth):
        status, headers, body, final, hops = self.fetcher.get(url)
        if status == 0:
            return []
        out = []

        # Every hop of the redirect chain is a page in its own right. An SSO or
        # consent interstitial loads its own scripts, and those libraries are part
        # of the app's attack surface even though the browser leaves the page in
        # milliseconds.
        for hop_url, hop_status, hop_headers, hop_body in hops:
            self.add(core.detect_headers(hop_url, hop_headers))
            with self.lock:
                self.redirects.append((hop_url, hop_status, final))
            if hop_body and hop_body.strip():
                hop_key = hop_url + "#hop"
                with self.lock:
                    seen_hop = hop_key in self.seen
                    self.seen.add(hop_key)
                if not seen_hop:
                    if self.args.verbose:
                        log("[>] %d hop    %s" % (hop_status, hop_url))
                    out.extend(self.process(hop_url,
                                            guess_kind(hop_url, hop_headers.get("content-type", "")),
                                            hop_body, hop_headers, depth))

        if final != url:
            # A redirect that lands on another domain (app.tld -> sso.idp.tld) used
            # to fall outside scope, so its pages were never crawled.
            #
            # --no-redirect-scope used to gate only the LOG LINE: scope was
            # widened either way, so the one flag a tester has for holding the
            # crawl inside the engagement did nothing except stop telling them.
            if self.args.follow_redirect_scope:
                moved = self.note_scope(final)
                if moved:
                    log("[*] redirect widened scope to %s (%s -> %s)" % (moved, url, final))
            with self.lock:
                self.redirects.append((url, status, final))

        if status >= 400:
            # A 404 from a probed manifest path is not a file the site has; its
            # Server header is already counted from the pages that do exist.
            return out
        self.add(core.detect_headers(final, headers))
        if not body:
            return out
        out.extend(self.process(final, guess_kind(final, headers.get("content-type", "")),
                                body, headers, depth))
        return out

    def process(self, url, kind, body, headers, depth):
        """Fingerprint one response and return [(url, depth)] of new links."""
        sha1 = hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()
        with self.lock:
            self.assets.append((url, kind, len(body), sha1))
            # R4: nothing fails silently. detect() cuts the text at --scan-bytes,
            # so anything past that point is invisible and the operator has to be
            # told which files it happened to.
            if len(body) > self.args.scan_bytes:
                self.oversized.append((url, len(body)))
        if self.args.verbose:
            log("[+] %-4s %9s  %s" % (kind, "%d B" % len(body), url))

        if self.grep_rx:
            for gm in list(self.grep_rx.finditer(body))[:20]:
                ln, col = core.line_col(body, gm.start())
                with self.lock:
                    self.grep_hits.append((url, ln, col, core.snippet(body, gm.start())))

        self.add(core.detect_path(url))
        is_map = kind == "map" or body.lstrip()[:14].startswith('{"version":3')
        if is_map:
            maps, sources = core.detect_sourcemap(body, url)
            self.add(maps)
            for name, text in sources:
                label = "%s -> %s" % (url, name)
                self.add(core.detect(text, label, do_presence=False,
                                     scan_limit=self.args.scan_bytes))
                if self.retire:
                    self.add(self.retire.scan(label, text))
        else:
            self.add(core.detect(body, url, scan_limit=self.args.scan_bytes))
            if self.retire:
                self.add(self.retire.scan(url, body, sha1))
            if kind == "html":
                self.add(core.detect_html_extras(body, url))
                idx_done = False
                for i, m in enumerate(RE_SCRIPT_BLOCK.finditer(body)):
                    inline = m.group(2)
                    if len(inline.strip()) <= 40:
                        continue
                    if not idx_done:
                        idx_done = True
                    base_line = core.line_col(body, m.start(2))[0]
                    for f in core.detect(inline, "%s [inline script #%d]" % (url, i + 1)):
                        f["line"] += base_line - 1
                        self.add([f])

        if self.args.dir:
            return []

        out = []
        links = extract_links(body, kind, self.args.crawl_pages)

        # Client-side redirects: meta refresh and JS location assignments. No HTTP
        # client follows these, so without this the crawl stops at a one-line
        # "redirecting..." page and never reaches the real application.
        if kind in ("html", "js") and self.args.follow_client_redirects:
            for raw in core.extract_redirects(body):
                try:
                    target = urldefrag(urljoin(url, raw))[0]
                except Exception:
                    continue
                if not target.startswith("http") or target == url:
                    continue
                with self.lock:
                    self.redirects.append((url, "client", target))
                # A client-side redirect is a string in a response body, not the
                # server authoritatively redirecting you, so it is far weaker
                # evidence than a 3xx and trivially attacker-controlled.
                # --no-redirect-scope now covers it too: it used to widen scope
                # unconditionally, so a page saying location="https://evil.tld/"
                # pulled that host into the crawl whatever the flag said.
                if self.args.follow_redirect_scope:
                    moved = self.note_scope(target)
                    if moved:
                        log("[*] client-side redirect widened scope to %s (%s -> %s)"
                            % (moved, url, target))
                elif self.args.verbose:
                    log("[*] client redirect to %s: scope not widened "
                        "(--no-redirect-scope)" % target)
                # Always queued either way; should_fetch() applies the scope test,
                # so a same-host hop still gets crawled and an off-host one does
                # not unless scope was deliberately widened above.
                if self.args.verbose:
                    log("[>] client redirect  %s -> %s" % (url, target))
                links.add(target)

        if kind == "json" or url.split("?")[0].endswith(("manifest.json", "sw.js",
                                                         "service-worker.js")):
            links |= extract_manifest_assets(body)
        if self.args.guess_chunks and kind == "js":
            links |= guess_webpack_chunks(body, url)
        m = RE_NEXT_BUILDID.search(body)
        if m:
            root = "%s://%s" % (urlparse(url).scheme, urlparse(url).netloc)
            for suffix in ("_buildManifest.js", "_ssgManifest.js"):
                links.add("%s/_next/static/%s/%s" % (root, m.group(1), suffix))

        for raw in links:
            raw = (raw or "").strip()
            if not raw or raw.startswith(("data:", "javascript:", "mailto:", "#", "blob:")):
                continue
            try:
                u = urldefrag(urljoin(url, raw))[0]
            except Exception:
                continue
            if not u.startswith("http"):
                continue
            if not self.args.allow_unsafe_links and core.is_unsafe_url(u):
                # GET is not always safe: /logout ends the session this crawl is
                # using, /item/42/delete may do exactly that.
                with self.lock:
                    new = u not in self.unsafe_skipped
                    self.unsafe_skipped.add(u)
                if new and self.args.verbose:
                    log("[-] not requested (logout/destructive): %s" % u)
                continue
            k = guess_kind(u)
            if k == "other" and not self.args.crawl_pages:
                continue
            if self.should_fetch(u, k):
                out.append((u, depth + 1))
            if k == "js" and self.args.probe_maps:
                mu = u.split("?")[0] + ".map"
                if self.should_fetch(mu, "map"):
                    out.append((mu, depth + 1))
        if kind == "js" and self.args.probe_maps:
            mu = url.split("?")[0] + ".map"
            if self.should_fetch(mu, "map"):
                out.append((mu, depth + 1))
        return out

    def run_local(self):
        root = os.path.abspath(self.args.dir)
        if not os.path.isdir(root):
            self.fatal = "not a directory: %s" % root
            return
        count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in (".git", ".svn")]
            for fn in filenames:
                if not fn.lower().endswith(TEXT_EXT):
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(p) > self.args.max_size:
                        continue
                    with io.open(p, encoding="utf-8", errors="replace") as f:
                        body = f.read()
                except Exception:
                    continue
                rel = os.path.relpath(p, root)
                self.seen.add(rel)
                self.process(rel, guess_kind(fn), body, {}, 0)
                count += 1
        print("[*] local scan: %d files read under %s" % (count, root))


# --------------------------------------------------------------------------- output
def term_width(default=120):
    try:
        return max(96, min(shutil.get_terminal_size((default, 24)).columns, 170))
    except Exception:
        return default


def write_outputs(rows, sc, args):
    dbs = core.describe_databases(sc.vulndb)
    if args.json:
        payload = {"tool": "jsinv", "core_version": core.__version__,
                   "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
                   "target": args.url or [args.dir or args.har or args.browser_json],
                   "vulnerability_data": dbs,
                   "files_processed": len(sc.assets),
                   "redirect_chains": [{"from": a, "status": b, "to": c}
                                       for a, b, c in sc.redirects],
                   "components": core.rows_to_json(rows),
                   "files": [{"url": a[0], "kind": a[1], "bytes": a[2], "sha1": a[3]}
                             for a in sc.assets]}
        with io.open(args.json, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(payload, indent=2, default=str))
        print("[*] JSON     -> %s" % args.json)
    target = ", ".join(args.url) if args.url else (args.dir or args.har or
                                                   args.browser_json or "-")
    if args.sbom:
        with io.open(args.sbom, "w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(core.cyclonedx(rows, target), indent=2))
        print("[*] SBOM     -> %s" % args.sbom)
    if args.csv:
        # utf-8-sig: the BOM is what makes Excel read UTF-8; cells are formula-safe
        with io.open(args.csv, "w", newline="", encoding="utf-8-sig") as f:
            f.write(core.csv_document(rows))
        print("[*] CSV      -> %s" % args.csv)
    if args.md:
        meta = [("Target", target),
                ("Generated", time.strftime("%Y-%m-%d %H:%M:%S")),
                ("Files analysed", str(len(sc.assets))),
                ("Vulnerability data", dbs)]
        with io.open(args.md, "w", encoding="utf-8", newline="\n") as f:
            f.write(core.render_markdown(rows, meta, args.max_locations,
                                         not args.no_appendix, args.full_paths))
        print("[*] Markdown -> %s" % args.md)


# --------------------------------------------------------------------------- cli
def app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def find_retire_db():
    for d in (os.getcwd(), app_dir(), os.path.join(app_dir(), "data")):
        for n in ("jsrepository-v2.json", "jsrepository.json", "jsrepository-v3.json"):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                return p
    return None


def ask(prompt):
    sys.stdout.write(prompt)
    sys.stdout.flush()
    return (sys.stdin.readline() or "").strip()


def prompt_args(ap):
    print("=" * 70)
    print(" JS Component Inventory - interactive mode")
    print(" (run with --help for the full command line)")
    print("=" * 70)
    target = ""
    while not target:
        target = ask("Target URL (e.g. https://app.target.tld/): ")
    argv = ["-u", target]
    proxy = ask("Proxy [blank = none, 'b' = Burp on 127.0.0.1:8080]: ")
    if proxy.lower() == "b":
        argv += ["--proxy", "http://127.0.0.1:8080"]
    elif proxy:
        argv += ["--proxy", proxy]
    cookie = ask("Cookie header [blank = unauthenticated]: ")
    if cookie:
        argv += ["--cookie", cookie]
    bj = ask("Path to browser JSON from jsinv-collect.js [blank = none]: ")
    if bj:
        argv += ["--browser-json", bj]
    base = ask("Output name [default: inventory]: ") or "inventory"
    argv += ["--md", base + ".md", "--csv", base + ".csv", "--json", base + ".json",
             "--sbom", base + ".cdx.json",
             "--log", base + "-crawl.log"]
    if ask("Guess lazily loaded webpack chunks? [y/N]: ").lower() == "y":
        argv.append("--guess-chunks")
    print("")
    return ap.parse_args(argv)


def build_parser():
    ap = argparse.ArgumentParser(
        description="Recursive client-side component inventory with versions and line numbers.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Only use against systems you are authorised to test.")
    src = ap.add_argument_group("input (combine freely)")
    src.add_argument("-u", "--url", action="append", help="target URL (repeatable)")
    src.add_argument("--urls-file", help="file with one URL per line")
    src.add_argument("-d", "--dir", help="scan a local directory instead of crawling")
    src.add_argument("--har", help="HAR export from Burp/Chrome; uses captured bodies")
    src.add_argument("--browser-json", metavar="FILE",
                     help="output of jsinv-collect.js: merges runtime-only versions and "
                          "seeds every resource the browser actually fetched")

    net = ap.add_argument_group("http")
    net.add_argument("-H", "--header", action="append", help='e.g. -H "Cookie: a=b"')
    net.add_argument("--cookie", help="Cookie header value")
    net.add_argument("--proxy", help="e.g. http://127.0.0.1:8080 (Burp)")
    net.add_argument("--verify", action="store_true", help="verify TLS (default: off)")
    net.add_argument("--user-agent", default=DEFAULT_UA)
    net.add_argument("--timeout", type=float, default=20)
    net.add_argument("--threads", type=int, default=10)
    net.add_argument("--delay", type=float, default=0, help="seconds between requests per worker")

    cr = ap.add_argument_group("crawl")
    cr.add_argument("--depth", type=int, default=3, help="max HTML crawl depth (default 3)")
    cr.add_argument("--max-files", type=int, default=1500, help="cap on files ANALYSED")
    cr.add_argument("--max-size", type=int, default=12 * 1024 * 1024)
    cr.add_argument("--all-domains", action="store_true")
    cr.add_argument("--allow-domain", action="append", help="extra in-scope host regex")
    cr.add_argument("--no-crawl-pages", dest="crawl_pages", action="store_false",
                    help="assets only, do not follow <a href>")
    cr.add_argument("--no-probe-maps", dest="probe_maps", action="store_false",
                    help="do not blind-probe <file>.js.map")
    cr.add_argument("--no-manifests", dest="manifests", action="store_false",
                    help="do not probe asset manifests and service workers")
    cr.add_argument("--no-client-redirects", dest="follow_client_redirects",
                    action="store_false",
                    help="do not follow meta-refresh / JS location redirects")
    cr.add_argument("--no-redirect-scope", dest="follow_redirect_scope",
                    action="store_false",
                    help="do not widen crawl scope to hosts reached via redirect "
                         "(by default a redirect target becomes in scope, which is "
                         "what you want for SSO/login flows)")
    cr.add_argument("--allow-unsafe-links", action="store_true",
                    help="also request links that look like logout or destructive "
                         "actions (/logout, /delete, /unsubscribe ...); off by default "
                         "because they can end the session the crawl is using")
    cr.add_argument("--guess-chunks", action="store_true",
                    help="reconstruct lazily loaded webpack chunk URLs (noisy: many 404s)")

    det = ap.add_argument_group("detection / output")
    det.add_argument("--retire-db", help="retire.js jsrepository JSON (adds CVE mapping)")
    det.add_argument("--osv", metavar="PATH",
                     help="OSV.dev data: a directory of advisory JSON, an all.zip, or a "
                          "single file. Free and bulk-downloadable: curl -sO https://"
                          "osv-vulnerabilities.storage.googleapis.com/npm/all.zip")
    det.add_argument("--snyk", metavar="FILE",
                     help="Snyk JSON you generate yourself (`snyk test --json`, an API "
                          "response, or a {package: [vulns]} map). Snyk's database is "
                          "proprietary so none ships with this tool")
    det.add_argument("--signatures", help="extra signature pack (JSON)")
    det.add_argument("--scan-bytes", type=int, default=core.DEFAULT_SCAN_LIMIT,
                     help="max bytes per file fed to the regexes")
    det.add_argument("--min-confidence", choices=["low", "medium", "high"], default="low")
    det.add_argument("--only-versioned", action="store_true")
    det.add_argument("--no-collapse", action="store_true",
                     help="keep version-less rows even when versioned elsewhere")
    det.add_argument("--full-paths", action="store_true")
    det.add_argument("--no-appendix", action="store_true", help="markdown: no evidence section")
    det.add_argument("--max-locations", type=int, default=5)
    det.add_argument("--grep", metavar="REGEX",
                     help="also report raw regex matches with file:line:col - use this to "
                          "find evidence for a component the signatures miss")
    det.add_argument("--fast", action="store_true",
                     help="speed preset: smaller scan window, medium confidence floor")
    det.add_argument("--json"), det.add_argument("--csv"), det.add_argument("--md")
    det.add_argument("--sbom", metavar="FILE", help="CycloneDX 1.6 JSON SBOM (name it *.cdx.json)")
    det.add_argument("--log", help="write the -v crawl trace here instead of stderr")
    det.add_argument("-v", "--verbose", action="store_true")
    det.add_argument("--selftest", action="store_true",
                     help="run the built-in detection regression suite and exit")
    return ap


def safe_console():
    """Never die printing a character the console cannot show. On Windows a piped
    or redirected stdout is cp1252, and one such character in a component name
    used to crash the run before any report was written."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except Exception:
            pass


def check_output_paths(ap, args):
    """Fail before the scan, not after it, when a report cannot be written."""
    for flag in ("json", "csv", "md", "sbom", "log"):
        path = getattr(args, flag, None)
        if not path:
            continue
        folder = os.path.dirname(os.path.abspath(path))
        if not os.path.isdir(folder):
            ap.error("--%s %s: folder %s does not exist" % (flag, path, folder))
        if os.path.isdir(path):
            ap.error("--%s %s is a folder, not a file" % (flag, path))


def main():
    global LOG_FH
    safe_console()
    ap = build_parser()

    if "--selftest" in sys.argv:
        ok, bad, report = run_selftest_cli()
        print("\n".join(report))
        return 1 if bad else 0

    if len(sys.argv) == 1 and sys.stdin is not None and sys.stdin.isatty():
        args = prompt_args(ap)
    else:
        args = ap.parse_args()

    if not (args.url or args.urls_file or args.dir or args.har or args.browser_json):
        ap.error("provide -u/--url, --urls-file, -d/--dir, --har or --browser-json")

    if args.fast:
        args.scan_bytes = min(args.scan_bytes, 1500000)
        if args.min_confidence == "low":
            args.min_confidence = "medium"
    check_output_paths(ap, args)
    args.retire_db_explicit = bool(args.retire_db)
    if not args.retire_db:
        found = find_retire_db()
        if found:
            args.retire_db = found
    if args.log:
        LOG_FH = io.open(args.log, "w", encoding="utf-8")
        args.verbose = True

    t0 = time.time()
    sc = Scanner(args)
    try:
        sc.run()
    except KeyboardInterrupt:
        print("\n[!] interrupted - reporting what was collected so far")
    if sc.fatal:
        print("[!] %s" % sc.fatal)
        print("[!] stopped: no report written")
        return 2

    rows = core.consolidate(list(sc.findings.values()), collapse=not args.no_collapse)
    rows = core.filter_rows(rows, args.min_confidence, args.only_versioned)
    print(core.render_table(rows, term_width(), args.full_paths))

    if sc.grep_hits:
        w = term_width()
        print("\n" + "=" * w)
        print(" --grep MATCHES - %d" % len(sc.grep_hits))
        print("=" * w)
        for url, ln, col, ev in sc.grep_hits[:200]:
            print(" %s:%d:%d" % (core.clean_cell(url, w - 20), ln, col))
            print("     %s" % core.clean_cell(ev, w - 8))
    elif args.grep:
        print("\n[*] --grep: no matches for %r in %d files" % (args.grep, len(sc.assets)))

    if sc.redirects:
        w = term_width()
        print("\n" + "=" * w)
        print(" REDIRECT CHAINS - %d hop(s) observed and scanned" % len(sc.redirects))
        print("=" * w)
        shown = []
        for src, status, dst in sc.redirects:
            key = (src, dst)
            if key in shown:
                continue
            shown.append(key)
            print(" %-6s %s" % (status, core.clean_cell(src, w - 50)))
            print("        -> %s" % core.clean_cell(dst, w - 12))
            if len(shown) >= 40:
                print("        ... %d more" % (len(sc.redirects) - 40))
                break

    if sc.truncated:
        print("\n[!] --max-files (%d) reached: inventory is INCOMPLETE. Raise it."
              % args.max_files)
    if sc.oversized:
        print("\n[!] %d file(s) larger than --scan-bytes (%d): only the first %d bytes "
              "were scanned. Raise --scan-bytes to cover them."
              % (len(sc.oversized), args.scan_bytes, args.scan_bytes))
        for u, n in sc.oversized[:5]:
            print("      %9d B  %s" % (n, core.clean_cell(u, 90)))
        if len(sc.oversized) > 5:
            print("      ... %d more" % (len(sc.oversized) - 5))
    if not rows and sc.assets:
        print("\n[!] %d files analysed but no components identified. Try --min-confidence "
              "low, and --grep <library> to check what the files actually contain."
              % len(sc.assets))

    if sc.unsafe_skipped:
        sample = sorted(sc.unsafe_skipped)
        print("\n[*] %d logout/destructive-looking link(s) not requested "
              "(--allow-unsafe-links to include them):" % len(sample))
        for u in sample[:5]:
            print("      %s" % core.clean_cell(u, 110))
        if len(sample) > 5:
            print("      ... %d more" % (len(sample) - 5))

    failures = sc.fetcher.failures if sc.fetcher else []
    if failures:
        print("\n[!] %d request(s) got no response, e.g. %s (%s)"
              % (len(failures), core.clean_cell(failures[0][0], 80), failures[0][1]))

    print("\n[*] %d files analysed | %d raw findings | %d components | %.1fs"
          % (len(sc.assets), len(sc.findings), len(rows), time.time() - t0))
    print("[*] vulnerability data: %s" % core.describe_databases(sc.vulndb))
    write_outputs(rows, sc, args)
    if LOG_FH:
        LOG_FH.close()
        print("[*] Crawl log -> %s" % args.log)
    if failures and not sc.assets:
        # Every request failed: an empty inventory here means "could not look",
        # not "nothing there", and must not read as a clean result.
        print("[!] the target never answered: this is NOT a clean result")
        return 3
    return 0


def run_selftest_cli():
    ok, bad, lines = core.run_selftest()
    head = ["", "=" * 78, " DETECTION SELF-TEST  (jsinv_core %s)" % core.__version__,
            " Every case here is a bug that was found and fixed; a failure is a regression.",
            "=" * 78]
    return ok, bad, head + lines


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        if getattr(sys, "frozen", False) and sys.stdin is not None and sys.stdin.isatty():
            try:
                sys.stdout.write("\nDone. Press Enter to close...")
                sys.stdout.flush()
                sys.stdin.readline()
            except Exception:
                pass
