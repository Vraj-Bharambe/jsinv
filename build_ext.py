#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_ext.py - emits the Chromium and Firefox/Zen builds from one source tree.

WHY A BUILD SCRIPT

    Two hand-maintained copies of an extension drift, and this project has already
    paid for that twice: the Burp extension's copied detector tables fell to 49
    signatures against the CLI's 79 and silently under-reported on live targets.

    So there is exactly one source (jsinv-ext/), and the JavaScript in it is
    byte-for-byte identical in both outputs. The ONLY difference between the two
    builds is manifest.json, because the two engines genuinely disagree about:

      - background:  Chromium MV3 wants a service_worker; Firefox MV3 has no
                     service workers for extensions and wants an event page
                     ("scripts"). Shipping the Chromium manifest to Firefox makes
                     the add-on install and then do nothing at all.
      - options:     Chromium reads options_page; Firefox wants options_ui.
      - identity:    Firefox needs browser_specific_settings.gecko.id, otherwise
                     storage is not persisted between sessions and the add-on
                     cannot be loaded from about:debugging reliably.
      - minimum:     content_scripts "world": "MAIN" needs Firefox 128+, so the
                     build pins strict_min_version rather than failing obscurely.

    The shared JavaScript already handles the API difference at runtime through
    platform.js (`globalThis.browser ?? globalThis.chrome`), which is exercised by
    the Chromium end-to-end test, so the shim itself is not untested code.

USAGE
    python3 build_ext.py                 # writes dist/jsinv-chromium and dist/jsinv-firefox
    python3 build_ext.py --lint-only     # just run the portability checks
"""

import argparse
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "jsinv-ext")
DIST = os.path.join(HERE, "dist")
# Ready-to-load copies of the builds, committed so a plain `git clone` can load the
# extension with no build step. Generated: never edit them by hand.
LOADABLE = os.path.join(HERE, "extension")
LOADABLE_TARGETS = ("chromium", "firefox")

VERSION = "3.1.0"


def manifest_version(version):
    """Browsers take only 1-4 dot-separated integers: a beta carries its number
    as a fourth part (3.0.0-beta.1 -> 3.0.0.1); a release is unchanged."""
    m = re.match(r'^(\d+\.\d+\.\d+)(?:-(?:beta|rc)\.(\d+))?$', version)
    if not m:
        raise SystemExit("VERSION %r is not X.Y.Z or X.Y.Z-beta.N" % version)
    return m.group(1) + ("." + m.group(2) if m.group(2) else "")

GECKO_ID = "jsinv@local.tool"
# content_scripts "world": "MAIN" needs Firefox 128, and data_collection_permissions
# (which addons.mozilla.org requires) needs 140. ESR 128 is end-of-life.
FIREFOX_MIN = "140.0"

FIREFOX_CSP = "script-src 'self'; object-src 'self'"

SHARED_FILES = [
    "background.js", "bridge.js", "collector.js", "common.js", "detect.js", "export.js", "platform.js",
    "popup.html", "popup.css", "popup.js", "options.html", "options.css",
    "options.js", "rules.js", "scope.js", "selftest.js", "vulndb.js", "zip.js",
]
SHARED_DIRS = ["icons"]

COMMON = {
    "manifest_version": 3,
    "name": "jsinv - JS Component Inventory",
    "version": manifest_version(VERSION),
    "description": (
        # The Chrome Web Store refuses a description over 132 characters.
        "Lists a website's JavaScript libraries with versions and known CVEs, from pages, "
        "bundles and sourcemaps. For security testing."
    ),
    # Every entry must be used: addons.mozilla.org rejects unneeded permissions.
    "permissions": ["storage", "unlimitedStorage", "webRequest", "webNavigation",
                    "tabs", "downloads", "alarms"],
    "host_permissions": ["<all_urls>"],
    "content_scripts": [
        {"matches": ["<all_urls>"], "js": ["collector.js"],
         "run_at": "document_idle", "world": "MAIN", "all_frames": False},
        {"matches": ["<all_urls>"], "js": ["bridge.js"],
         "run_at": "document_start", "world": "ISOLATED", "all_frames": False},
    ],
    "action": {"default_popup": "popup.html", "default_title": "JS Component Inventory"},
    "icons": {"16": "icons/icon16.png", "32": "icons/icon32.png", "48": "icons/icon48.png",
              "128": "icons/icon128.png"},
}


def chromium_manifest():
    m = json.loads(json.dumps(COMMON))
    m["background"] = {"service_worker": "background.js", "type": "module"}
    m["options_page"] = "options.html"
    # content_scripts "world": "MAIN" needs Chrome 111.
    m["minimum_chrome_version"] = "111"
    if m["version"] != VERSION:
        m["version_name"] = VERSION     # Chromium shows "3.0.0-beta.1" instead of 3.0.0.1
    return m


def firefox_manifest():
    m = json.loads(json.dumps(COMMON))
    # Firefox has no extension service workers: MV3 background is an event page.
    m["background"] = {"scripts": ["background.js"], "type": "module"}
    m["options_ui"] = {"page": "options.html", "open_in_tab": True}
    # Firefox's default MV3 policy adds upgrade-insecure-requests, which rewrites the
    # background's http:// fetches to https:// (localhost excepted): every plain-HTTP
    # target, typically an internal app, then had 0 files analysed. Scripts stay 'self'.
    m["content_security_policy"] = {"extension_pages": FIREFOX_CSP}
    m["browser_specific_settings"] = {
        # Required by Mozilla for new add-ons since Nov 2025. "none" is accurate:
        # nothing read from pages leaves the browser. Burp sync only pulls from Burp
        # (a GET carrying the pairing token); databases are plain downloads.
        # No gecko_android: desktop only (downloads/export do not work on Android).
        "gecko": {"id": GECKO_ID, "strict_min_version": FIREFOX_MIN,
                  "data_collection_permissions": {"required": ["none"]}},
    }
    return m


def firefox_classic_manifest():
    """Fallback for a Firefox build that will not run a module background page."""
    m = firefox_manifest()
    m["background"] = {"scripts": ["background.bundle.js"]}
    return m


TARGETS = {
    "chromium": chromium_manifest,
    "firefox": firefox_manifest,
    "firefox-classic": firefox_classic_manifest,
}

# ------------------------------------------------------------------ bundling
RE_IMPORT = re.compile(
    r'^import\s+(?:[\s\S]*?)\s+from\s+["\']\./([\w.\-]+)["\'];?\s*$|'
    r'^import\s+["\']\./([\w.\-]+)["\'];?\s*$',
    re.M)
RE_EXPORT_KW = re.compile(r'^export\s+(?=(?:async\s+)?(?:const|let|var|function|class)\b)', re.M)
RE_EXPORT_LIST = re.compile(r'^export\s*\{[^}]*\}\s*;?\s*$', re.M)


def module_deps(src_dir, entry, seen=None, order=None):
    """Depth-first module order for `entry`, dependencies first."""
    seen = set() if seen is None else seen
    order = [] if order is None else order
    if entry in seen:
        return order
    seen.add(entry)
    text = open(os.path.join(src_dir, entry), encoding="utf-8").read()
    for m in RE_IMPORT.finditer(text):
        dep = m.group(1) or m.group(2)
        if dep and dep != entry:
            module_deps(src_dir, dep, seen, order)
    order.append(entry)
    return order


def bundle(src_dir, entry):
    """Flatten an ES-module graph into one classic script.

    Firefox Manifest V3 background pages take a list of scripts rather than a
    service worker, and whether `"type": "module"` is honoured varies by build.
    This produces a dependency-ordered single file with the import/export syntax
    removed, so the background works even where module background scripts do not.
    A flat concatenation is only safe because no two modules declare the same
    top-level name; build_ext.py checks that and refuses otherwise.
    """
    order = module_deps(src_dir, entry)
    seen_names, parts = {}, []
    decl = re.compile(
        r'^(?:export\s+)?(?:async\s+)?(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)',
        re.M)
    for fn in order:
        text = open(os.path.join(src_dir, fn), encoding="utf-8").read()
        for name in decl.findall(text):
            if name in seen_names and seen_names[name] != fn:
                raise SystemExit(
                    "ERROR: cannot bundle - `%s` is declared in both %s and %s"
                    % (name, seen_names[name], fn))
            seen_names[name] = fn
        text = RE_IMPORT.sub("", text)
        text = RE_EXPORT_LIST.sub("", text)
        text = RE_EXPORT_KW.sub("", text)
        parts.append("// ---- %s %s\n%s" % (fn, "-" * max(0, 60 - len(fn)), text.strip()))
    header = (
        "// GENERATED by build_ext.py - do not edit.\n"
        "// Flattened module graph (%s) as one classic script, for background\n"
        "// pages that do not load ES modules. Edit the sources, then rebuild.\n"
        % " -> ".join(order))
    return header + "\n\n" + "\n\n".join(parts) + "\n", order


# ------------------------------------------------------------------ lint
# APIs and manifest keys that work on one engine and silently fail on the other.
CHROME_ONLY_API = [
    (r'\bchrome\.(runtime|tabs|storage|webRequest|webNavigation|action|downloads|scripting|permissions)\.',
     "uses chrome.* directly; use the `api` shim from platform.js so Firefox gets "
     "promise-returning APIs"),
    (r'\bchrome\.declarativeNetRequest\b', "declarativeNetRequest differs on Firefox"),
    (r'\boffscreen\b\s*\.', "chrome.offscreen has no Firefox equivalent"),
    (r'\bchrome\.sidePanel\b', "chrome.sidePanel has no Firefox equivalent"),
    (r'\bimportScripts\s*\(', "importScripts only exists in a service worker; "
                              "Firefox background pages are not service workers"),
]
# Things that are fine in a comment but not in code.
LINT_SKIP_LINE = re.compile(r'^\s*(//|\*|/\*)')


def lint(src_dir):
    """Returns a list of (file, line_no, line, reason)."""
    problems = []
    for fn in SHARED_FILES:
        if not fn.endswith(".js"):
            continue
        path = os.path.join(src_dir, fn)
        if not os.path.isfile(path):
            problems.append((fn, 0, "", "missing from the source tree"))
            continue
        for i, line in enumerate(open(path, encoding="utf-8"), 1):
            if LINT_SKIP_LINE.match(line):
                continue
            for pattern, reason in CHROME_ONLY_API:
                if re.search(pattern, line):
                    problems.append((fn, i, line.strip()[:90], reason))
    return problems


def check_manifest(m, target):
    """Catch the manifest mistakes that make an add-on install and do nothing."""
    errs = []
    bg = m.get("background", {})
    if target.startswith("firefox"):
        if "service_worker" in bg:
            errs.append("firefox manifest must not use background.service_worker")
        if "scripts" not in bg:
            errs.append("firefox manifest needs background.scripts")
        if "browser_specific_settings" not in m:
            errs.append("firefox manifest needs browser_specific_settings.gecko.id")
        if "options_page" in m:
            errs.append("firefox wants options_ui, not options_page")
    else:
        if "scripts" in bg:
            errs.append("chromium manifest must use background.service_worker")
        if "browser_specific_settings" in m:
            errs.append("browser_specific_settings is Firefox-only")
        if int(m.get("minimum_chrome_version", "0")) < 111:
            errs.append('content_scripts "world": "MAIN" needs minimum_chrome_version 111')
    if len(m.get("description", "")) > 132:
        errs.append("description is over 132 characters: the Chrome Web Store refuses the upload")
    # world:"MAIN" is what makes the runtime read possible; losing it is silent
    worlds = [c.get("world") for c in m.get("content_scripts", [])]
    if "MAIN" not in worlds:
        errs.append('no content script runs in the MAIN world - runtime version '
                    'reads (the Wappalyzer-style oracle) would stop working')

    # Gecko rejects an add-on outright for these, with a terse parse error.
    if target.startswith("firefox"):
        gecko = (m.get("browser_specific_settings") or {}).get("gecko") or {}
        gid = gecko.get("id", "")
        if not (re.match(r'^[^@\s]+@[^@\s]+$', gid) or re.match(r'^\{[0-9a-fA-F-]{36}\}$', gid)):
            errs.append("gecko.id must look like an email or a {GUID}, got %r" % gid)
        if "world" in str(m.get("content_scripts")) and not gecko.get("strict_min_version"):
            errs.append('content_scripts "world" needs strict_min_version (Firefox 128+)')
        csp = (m.get("content_security_policy") or {}).get("extension_pages", "")
        if "upgrade-insecure-requests" in csp or "script-src 'self'" not in csp:
            errs.append("Firefox needs a CSP without upgrade-insecure-requests (or http:// "
                        "targets cannot be fetched) and with script-src 'self'")
        if gecko.get("data_collection_permissions") and \
                int(gecko.get("strict_min_version", "0").split(".")[0]) < 140:
            errs.append("data_collection_permissions needs strict_min_version 140+")
        for perm in m.get("permissions", []):
            if perm in ("offscreen", "sidePanel", "declarativeNetRequestWithHostAccess",
                        "favicon", "system.display"):
                errs.append("permission %r is not supported on Firefox" % perm)
    if not re.match(r'^\d+(\.\d+){0,3}$', m.get("version", "")):
        errs.append("version %r is not a valid extension version" % m.get("version"))
    for size, rel in (m.get("icons") or {}).items():
        if not os.path.isfile(os.path.join(SRC, rel)):
            errs.append("icon %s missing: %s" % (size, rel))
    for entry in m.get("content_scripts", []):
        for js in entry.get("js", []):
            if js not in SHARED_FILES:
                errs.append("content script %s is not in SHARED_FILES" % js)
    return errs


def build(target, out_dir):
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)
    os.makedirs(out_dir)
    for fn in SHARED_FILES:
        shutil.copy2(os.path.join(SRC, fn), os.path.join(out_dir, fn))
    for d in SHARED_DIRS:
        shutil.copytree(os.path.join(SRC, d), os.path.join(out_dir, d))
    if target == "firefox-classic":
        code, order = bundle(SRC, "background.js")
        with open(os.path.join(out_dir, "background.bundle.js"), "w", encoding="utf-8", newline="\n") as f:
            f.write(code)
        # the module entry is unused here; drop it to avoid confusion
        os.remove(os.path.join(out_dir, "background.js"))
    manifest = TARGETS[target]()
    errs = check_manifest(manifest, target)
    if errs:
        raise SystemExit("ERROR: %s manifest is wrong:\n  - %s" % (target, "\n  - ".join(errs)))
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    return manifest


def tree_files(root):
    out = {}
    for base, _dirs, files in os.walk(root):
        for fn in files:
            full = os.path.join(base, fn)
            with open(full, "rb") as f:
                out[os.path.relpath(full, root).replace(os.sep, "/")] = f.read()
    return out


def sync_loadable(dist, check):
    """Make extension/<target> equal dist/jsinv-<target>. Returns the stale targets."""
    stale = []
    for target in LOADABLE_TARGETS:
        built, kept = os.path.join(dist, "jsinv-" + target), os.path.join(LOADABLE, target)
        fresh, old = tree_files(built), tree_files(kept) if os.path.isdir(kept) else {}
        changed = sorted(n for n in set(fresh) | set(old) if fresh.get(n) != old.get(n))
        if not changed:
            print("  ok   extension/%s matches the build" % target)
            continue
        stale.append(target)
        if check:
            print("  FAIL extension/%s is stale: %s" % (target, ", ".join(changed[:6])))
        else:
            if os.path.isdir(kept):
                shutil.rmtree(kept)
            shutil.copytree(built, kept)
            print("  ok   extension/%s refreshed (%d file(s) changed)" % (target, len(changed)))
    return stale


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--lint-only", action="store_true")
    ap.add_argument("--out", default=DIST)
    ap.add_argument("--check", action="store_true",
                    help="fail if the committed extension/ folders do not match the source")
    args = ap.parse_args()

    print("portability lint (%s)" % SRC)
    problems = lint(SRC)
    for fn, line_no, line, reason in problems:
        print("  FAIL %s:%s  %s\n       %s" % (fn, line_no, reason, line))
    if problems:
        return 1
    print("  ok   no engine-specific API use in the shared source")

    if args.lint_only:
        return 0

    print("\nbuilding")
    for target in TARGETS:
        out = os.path.join(args.out, "jsinv-" + target)
        m = build(target, out)
        bg = ("service worker" if "service_worker" in m["background"]
              else "event page (%s)" % ", ".join(m["background"]["scripts"]))
        extra = ""
        if target == "firefox":
            extra = "  min %s, id %s" % (
                m["browser_specific_settings"]["gecko"]["strict_min_version"],
                m["browser_specific_settings"]["gecko"]["id"])
        print("  %-9s -> %s\n            background: %s%s"
              % (target, out, bg, extra))

    print("\nready-to-load folders (committed, so a clone needs no build)")
    if sync_loadable(args.out, args.check) and args.check:
        print("  run `python build_ext.py` and commit extension/")
        return 1

    # Zip each build. Firefox accepts a zip (or .xpi) in about:debugging, and a
    # .xpi is what AMO signing takes if the add-on needs to survive a restart.
    import zipfile
    print("\npackaging")
    for target in TARGETS:
        out = os.path.join(args.out, "jsinv-" + target)
        ext = "xpi" if target.startswith("firefox") else "zip"
        pkg = os.path.join(args.out, "jsinv-%s.%s" % (target, ext))
        with zipfile.ZipFile(pkg, "w", zipfile.ZIP_DEFLATED) as z:
            for root, _dirs, files in os.walk(out):
                for fn in sorted(files):
                    full = os.path.join(root, fn)
                    z.write(full, os.path.relpath(full, out))
        print("  %-16s %6.0f KB  %s" % (target, os.path.getsize(pkg) / 1024, pkg))

    # Prove the two builds differ ONLY in the manifest.
    a = os.path.join(args.out, "jsinv-chromium")
    b = os.path.join(args.out, "jsinv-firefox")
    differing = []
    for fn in SHARED_FILES:
        if open(os.path.join(a, fn), "rb").read() != open(os.path.join(b, fn), "rb").read():
            differing.append(fn)
    print("\nshared files identical across both builds: %s"
          % ("yes, all %d" % len(SHARED_FILES) if not differing
             else "NO - %s differ" % differing))
    return 1 if differing else 0


if __name__ == "__main__":
    sys.exit(main())
