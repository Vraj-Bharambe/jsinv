"""retire.js component names map to the npm package OSV files them under.

    python3 tests/npm_name_test.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import jsinv_core as core  # noqa: E402

CASES = {"nextjs": "next", "threejs": "three", "highlightjs": "highlight.js",
         "jquery.datatables": "datatables.net", "jquery-ui-dialog": "jquery-ui",
         "froala": "froala-editor", "mustache.js": "mustache", "YUI": "yui",
         "jQuery": "jquery", "signalR": "@microsoft/signalr",
         "TweenLite": "gsap", "mapboxgl": "mapbox-gl", "@angular/core": "@angular/core"}
bad = [(k, core.npm_name(core.canon(k)), v) for k, v in CASES.items() if core.npm_name(core.canon(k)).lower() != v]
for k, got, want in bad:
    print("FAIL %s -> %s (want %s)" % (k, got, want))
# Every library with its own rule needs a known npm name, or the SBOM lists it without a package URL.
NOT_ON_NPM = {"Babel polyfill", "Cloudflare Turnstile", "Ext JS", "Lit SSR", "Stripe.js",
              "Web Components polyfill", "reCAPTCHA"}
ruled = {core.canon(s[0]) for s in core.SIGNATURES} - NOT_ON_NPM
for name in sorted(ruled):
    if not core.npm_purl({"component": name, "version": "1.0.0", "methods": ["signature"]}):
        bad.append((name, "", "a package URL"))
        print("FAIL %s has no package URL in the SBOM" % name)
print("%d passed, %d failed" % (len(CASES) + len(ruled) - len(bad), len(bad)))
sys.exit(1 if bad else 0)
