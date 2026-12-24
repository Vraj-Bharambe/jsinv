#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gen_js_rules.py - emits jsinv-ext/rules.js and burp/.../rules.json from jsinv_core.py.

WHY THIS EXISTS
    The Burp extension once had its detector tables copied in by hand. They drifted
    to 49 signatures against the CLI's 79, so the extension silently under-reported
    on the same target. jsinv_core.py is the single source of truth; the Burp
    extension imports it directly, and the browser extension cannot (it is
    JavaScript), so its rules are GENERATED from the same tables instead of retyped.

    Re-run this after ANY change to the signature, marker, canonical, npm-name or
    severity tables in jsinv_core.py:

        python3 gen_js_rules.py && node jsinv-ext/selftest.js

    The emitted file also carries the self-test fixtures, so the JS engine runs the
    identical regression suite as `jsinv.py --selftest`. That is the parity contract
    across all three front-ends.

All patterns in the core were verified JS-compatible (no scoped inline flags,
no lookbehind, no possessive quantifiers, no Python-only group syntax). This script
re-checks that on every run and refuses to emit a file that would silently differ.
"""

import io
import json
import os
import re
import sys

try:
    from re import _parser as parser        # Python 3.11+
except ImportError:
    import sre_parse as parser

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jsinv_core as core  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "jsinv-ext", "rules.js")
# The Montoya (Java) Burp extension loads the same tables as JSON from its jar.
OUT_JSON = os.path.join(HERE, "burp", "src", "main", "resources", "jsinv", "rules.json")

# Python regex constructs with no JavaScript equivalent. If a pattern ever gains
# one of these, the generator stops rather than emitting a subtly weaker rule.
JS_UNSAFE = [
    (r'\(\?-', "scoped inline flags (?-i:...)"),
    (r'\(\?<[=!]', "lookbehind"),
    (r'\(\?\(', "conditional group"),
    (r'\\Z', r"\Z anchor"),
    (r'\\A', r"\A anchor"),
    (r'\(\?[aiLmsux]+\)', "inline flag group"),
]


def to_js(pattern):
    """Python named groups and backreferences in the syntax JS and Java share."""
    return re.sub(r'\(\?P=(\w+)\)', r'\\k<\1>', pattern.replace("(?P<", "(?<"))


def needed_text(pattern):
    """Longest lower-case text every match of this pattern must contain, or "".
    Burp looks for it first: a substring search is far cheaper than Java's regex."""
    found = [""]

    def walk(items):
        run = ""
        for op, arg in items:
            if str(op) == "LITERAL" and arg < 128:
                run += chr(arg).lower()
                found.append(run)
                continue
            run = ""
            if str(op) == "SUBPATTERN":
                walk(arg[-1])
    walk(parser.parse(pattern))
    return max(found, key=len)


def check(pattern, where):
    for probe, label in JS_UNSAFE:
        if re.search(probe, pattern):
            raise SystemExit("ERROR: %s uses %s, which JavaScript cannot express:\n  %s"
                             % (where, label, pattern))
    try:
        re.compile(pattern)
    except re.error as exc:
        raise SystemExit("ERROR: %s is not a valid regex: %s" % (where, exc))
    return pattern


def flags_of(compiled):
    f = ""
    if compiled.flags & re.I:
        f += "i"
    if compiled.flags & re.M:
        f += "m"
    if compiled.flags & re.S:
        f += "s"
    return f


def js(value):
    """JSON is a subset of JS literal syntax, so this is safe for our data."""
    return json.dumps(value, ensure_ascii=False)


def pair_list(pairs, where):
    out = []
    for name, pattern in pairs:
        check(pattern, "%s[%s]" % (where, name))
        out.append("  [%s, %s]," % (js(name), js(to_js(pattern))))
    return "\n".join(out)


def standalone(names):
    out = []
    for n in names:
        rx = getattr(core, n)
        check(rx.pattern, n)
        out.append("  %s: { src: %s, flags: %s }," % (n, js(rx.pattern), js(flags_of(rx))))
    return "\n".join(out)


STANDALONE = ["RE_PKG_JSON", "RE_PKG_JSON_REV", "RE_BANNER", "RE_BANNER_BARE",
              "RE_REGISTRY", "RE_GLOBAL_VERSION", "RE_NPM_AT", "RE_NODE_MODULES",
              "RE_CDNJS", "RE_FILENAME_VER", "RE_QS_VER", "RE_SOURCEMAP",
              "RE_META_GEN", "RE_NG_VERSION", "VER_SUFFIX_JUNK",
              "RE_META_REFRESH", "RE_META_REFRESH_REV", "RE_JS_REDIRECT",
              "RE_JS_REDIRECT_CALL", "RE_PKG_PAIR", "RE_PKG_SHARE", "RE_BANNER_FILE",
              "RE_DIR_VER", "RE_HASHISH"]


def write(path, text):
    if not os.path.isdir(os.path.dirname(path)):
        os.makedirs(os.path.dirname(path))
    with io.open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def main():
    sig = pair_list(core.SIGNATURES, "SIGNATURES")
    mark = pair_list(core.MARKERS, "MARKERS")
    pres = pair_list(core.PRESENCE, "PRESENCE")

    selftest = [{"label": l, "input": t, "mode": m,
                 "expect": [list(e) for e in exp], "forbid": [list(b) for b in bad]}
                for l, t, m, exp, bad in core.SELFTEST]
    redirect_tests = [{"label": l, "input": b, "expect": list(e)}
                      for l, b, e in core.REDIRECT_SELFTEST]
    severity_tests = [{"label": l, "input": r, "expect": e}
                      for l, r, e in core.SEVERITY_SELFTEST]

    body = """// GENERATED FILE - DO NOT EDIT BY HAND.
//
// Emitted by gen_js_rules.py from jsinv_core.py (core version %s).
// jsinv_core.py is the single source of truth for detection; this file is a
// mechanical projection of its tables into JavaScript. Editing it by hand
// recreates the exact drift bug this generator exists to prevent: the Burp
// extension once had hand-copied tables that fell to 49 signatures against the
// CLI's 79, and silently under-reported on the same target.
//
// To change detection: edit jsinv_core.py, then run
//     python3 gen_js_rules.py && node jsinv-ext/selftest.js

export const CORE_VERSION = %s;

// [component, pattern] - pattern has ONE version capture group. Matched case-insensitively.
export const SIGNATURES = [
%s
];

// Internal brands that survive minification. These identify a component with
// confidence but usually carry NO version, because production builds tree-shake
// the version registration (Lit is the canonical case).
export const MARKERS = [
%s
];

// Weakest tier: the technology is present, no version available.
export const PRESENCE = [
%s
];

export const RE = {
%s
};

export const GENERIC_NAME_BLOCKLIST = new Set(%s);
export const CANONICAL = %s;
export const REGISTRY_NAMES = %s;
export const NPM_NAMES = %s;

export const SEVERITY_RANK = %s;
export const SEVERITY_LABEL = %s;
export const SEVERITY_ALIASES = %s;

// The same regression fixtures the Python suite uses. Every case is a bug that was
// found and fixed; a failure here is a real regression, not a style nit.
export const SELFTEST = %s;
export const REDIRECT_SELFTEST = %s;
export const SEVERITY_SELFTEST = %s;
""" % (core.__version__, js(core.__version__),
       sig, mark, pres, standalone(STANDALONE),
       js(sorted(core.GENERIC_NAME_BLOCKLIST)),
       js(core.CANONICAL), js(core.REGISTRY_NAMES), js(core.NPM_NAMES),
       js(core.SEVERITY_RANK), js(core.SEVERITY_LABEL), js(core._SEV_ALIASES),
       js(selftest), js(redirect_tests), js(severity_tests))

    write(OUT, body)
    data = {
        "_comment": "GENERATED by gen_js_rules.py from jsinv_core.py - do not edit by hand.",
        "CORE_VERSION": core.__version__,
        "SIGNATURES": [[n, to_js(p), needed_text(p)] for n, p in core.SIGNATURES],
        "MARKERS": [list(p) for p in core.MARKERS],
        "PRESENCE": [list(p) for p in core.PRESENCE],
        "RE": dict((n, {"src": getattr(core, n).pattern, "flags": flags_of(getattr(core, n))})
                   for n in STANDALONE + ["RE_UNSAFE_URL", "RE_STATIC_ASSET"]),
        "GENERIC_NAME_BLOCKLIST": sorted(core.GENERIC_NAME_BLOCKLIST),
        "CANONICAL": core.CANONICAL, "REGISTRY_NAMES": core.REGISTRY_NAMES,
        "NPM_NAMES": core.NPM_NAMES, "SEVERITY_RANK": core.SEVERITY_RANK,
        "SEVERITY_LABEL": core.SEVERITY_LABEL, "SEVERITY_ALIASES": core._SEV_ALIASES,
        "SELFTEST": selftest, "REDIRECT_SELFTEST": redirect_tests,
        "SEVERITY_SELFTEST": severity_tests,
    }
    check(core.RE_UNSAFE_URL.pattern, "RE_UNSAFE_URL")
    check(core.RE_STATIC_ASSET.pattern, "RE_STATIC_ASSET")
    write(OUT_JSON, json.dumps(data, ensure_ascii=False, indent=1, sort_keys=True) + "\n")

    print("wrote %s" % OUT)
    print("wrote %s" % OUT_JSON)
    print("  %d signatures, %d markers, %d presence rules, %d standalone regexes"
          % (len(core.SIGNATURES), len(core.MARKERS), len(core.PRESENCE), len(STANDALONE)))
    print("  %d detection fixtures, %d redirect fixtures, %d severity fixtures"
          % (len(selftest), len(redirect_tests), len(severity_tests)))
    print("  core version %s" % core.__version__)
    return 0


if __name__ == "__main__":
    sys.exit(main())
