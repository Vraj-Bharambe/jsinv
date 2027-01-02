# -*- coding: utf-8 -*-
"""
jsinv_core.py - shared detection engine for the JS component inventory tooling.

THIS FILE IS THE SINGLE SOURCE OF TRUTH.

It is imported by jsinv.py (the CLI) and jsinv_burp.py (the Python Burp
extension, Jython 2.7), so it must stay Python 2.7 AND 3.x compatible: no
f-strings, type hints, keyword-only args or nonlocal, and io.open() for open().
The browser extension (jsinv-ext/) and the Java Burp extension (burp/) are ports
of it, held to it by the generated rules and tests/engine-parity.mjs.

Why this file exists: in the previous design the detector tables were copied
into the extension by hand and silently drifted (49 signatures vs 65), so the
extension found far less than the CLI on the same target. One module, imported
by both, makes that class of bug impossible.

Design rules learned the hard way, do not regress them:
  R1  Recall beats precision. A false positive is eyeballed in seconds; a false
      negative silently ships an unreported vulnerable library. When tightening
      a pattern, add a self-test case proving the true positive still matches.
  R2  Not every component carries a version. Production builds tree-shake
      version strings (Lit is the canonical case). Report the component with an
      empty version rather than nothing at all - that is what Wappalyzer does.
  R3  Static scanning cannot see runtime state. Versions that only exist as live
      object properties come from the browser collector (jsinv-collect.js).
  R4  Nothing fails silently. Every entry point returns counts the caller can
      surface to the user.
  R5  Every bug ever fixed gets a SELFTEST case below. Run run_selftest() after
      any change, in both the CLI (--selftest) and the extension (Self-test).
"""

import hashlib
import io
import json
import math
import re
import sys
import time
import uuid
from functools import cmp_to_key

__version__ = "3.1.0"

# --------------------------------------------------------------------------- py2/3
try:
    STRING_TYPES = (str, unicode)          # noqa: F821
except NameError:
    STRING_TYPES = (str,)


def _u(s):
    """Best-effort text, never raises on odd bytes."""
    if isinstance(s, bytes):
        try:
            return s.decode("utf-8", "replace")
        except Exception:
            return s.decode("latin-1", "replace")
    return s


# =========================================================================== tables
GENERIC_NAME_BLOCKLIST = set("""
the this copyright license licensed version released all use see http https note based
original modified source and for with from under author build compiled generated includes
portions adapted derived contributors updated date built part powered using copyright(c)
redistribution permission software provided warranty rights reserved inc llc ltd foundation
since as prior only in available safari chrome firefox opera edge ie msie node
requires require required assuming starting at extracted when until before after compatible
tested works needs like per uses using adds added removes removed deprecated changed fixed
introduced supports see up in android ios webkit gecko es es3 es5 es6 es-5 ecmascript default
""".split())

# Start of a comment line or of a file's banner. "Datepicker for Bootstrap v1.10.0" and
# "Responsive requires DataTables 1.10.10" name a product in mid-sentence; only a name
# that opens the line is that product's own banner.
_LINE = r'(?:/\*[*!]*|//!?|[\r\n][ \t]*\*?)\s*(?:@(?:license|preserve)\s+)?'
# "React v16.11 and below", "jQuery UI 1.9+": the number is a condition, not this file's version.
_FILE_VERSION = (r'(?![\w.\-]|\s*\+|\s+(?:and|or|only|has|is|does|will|removed|added|to|on|in|when)\b'
                 r'|[ \t]+underscorejs\.org/LICENSE)')
# A version literal ("v"), or the minified variable holding it ("ref", see resolve_ref).
_LIT = r'["\'`](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\'`]'
_VER = r'(?:' + _LIT + r'|(?P<ref>[A-Za-z_$][\w$]*)(?![\w$]|\s*[.(\[]))'
# Next statement on the same exports object: ",e." or ";e."
_NEXT = r'\s*[,;]\s*[\w$]{1,40}\.'

# (component, regex with ONE version capture group). Matched case-insensitively.
# Patterns are ordered loosely by specificity; the first match per signature wins.
SIGNATURES = [
    # --- jQuery family -----------------------------------------------------
    ("jQuery",              r'\bjQuery\.fn\.jquery\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("jQuery",              r'/\*!?\s*jQuery\s+v([0-9][\w.\-]*)'),
    ("jQuery",              r'\bjquery\s*:\s*["\']([0-9]+\.[0-9]+[\w.\-]*)["\']'),
    ("jQuery UI",           _LINE + r'jQuery UI\s*[-@]?\s*v?([0-9][\w.\-]*)' + _FILE_VERSION),
    ("jQuery UI",           r'\$\.ui\s*=\s*\{\s*version\s*:\s*["\']([0-9][\w.\-]*)'),
    ("jQuery Migrate",      r'jQuery Migrate\s*[-@]?\s*v?([0-9][\w.\-]*)'),
    ("jQuery Validate",     r'jQuery Validation Plugin\s*[-v]*\s*([0-9][\w.\-]*)'),
    ("jQuery File Upload",  r'jQuery File Upload Plugin[\s\S]{0,40}?([0-9]+\.[0-9]+\.[0-9]+)'),
    # --- minified production code --------------------------------------
    # A build that strips license comments leaves no banner. These match the code
    # itself, as retire.js's AST queries do. Group "v" is the version; group "ref"
    # is a minified variable holding it, resolved to its nearest earlier
    # 'name="x.y.z"' (retire's "$$" resolution).
    ("jQuery",              r'\.fn\s*=\s*[\w$]+\.prototype\s*=\s*\{\s*jquery\s*:\s*' + _VER),
    ("jQuery UI",           r'\.extend\(\s*[\w$]+\.ui\s*,\s*\{\s*version\s*:\s*["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']'),
    ("jQuery UI",           r'\.ui\.version\s*=\s*["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']'),
    ("jQuery UI",           r'\.ui\s*=\s*\{\s*version\s*:\s*["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']'),
    ("Ember.js",            r'["\']ember/version["\'][^{]{0,80}\{[^}]{0,40}?\.default\s*=\s*["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']'),
    ("Dojo",                r'\.version\s*=\s*\{\s*major\s*:\s*([0-9]+)\s*,\s*minor\s*:\s*([0-9]+)\s*,\s*patch\s*:\s*([0-9]+)\s*,\s*flag\s*:'),
    ("Handlebars.js",       r'\b([\w$]+)\.HandlebarsEnvironment\s*=\s*[\w$]+\s*;[\s\S]{0,400}?\b\1\.VERSION\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))'),
    ("DOMPurify",           r'\b([\w$]+)\.version\s*=\s*["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']\s*[,;]\s*\1\.removed\s*='),
    ("Axios",               r'\b([\w$]+)\.VERSION\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))\s*[,;][\s\S]{0,200}?\b\1\.AxiosError\s*='),
    ("Axios",               r'\baxios\.VERSION\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))'),
    ("Lodash",              r'\.VERSION\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))\s*[,;][\s\S]{0,200}?["\']bind["\',\s]+bindKey'),
    ("ua-parser-js",        r'\b([\w$]+)\.VERSION\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))\s*[,;]\s*\1\.BROWSER\s*='),
    ("highlight.js",        r'\.safeMode\s*=[\s\S]{0,300}?\.versionString\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))'),
    ("zrender",             r'\b([\w$]+)\.showDebugDirtyRect\s*=[\s\S]{0,3000}?\b\1\.version\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))'),
    ("CKEditor 5",          r'\.CKEDITOR_VERSION\s*=\s*(?:["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)["\']|(?P<ref>[A-Za-z_$][\w$]*))'),
    # --- the same for more libraries: code only, no comments needed. Each anchor is the
    # neighbouring public API name, which minifiers keep.
    ("Axios",               r'\b([\w$]{1,40})\.VERSION\s*=\s*' + _VER + r'\s*[,;]\s*\1\.toFormData\s*='),
    ("Axios",               r'\bexports\s*=\s*\{\s*version\s*:\s*["\'](?P<v>0\.2[0-9]\.[0-9]+)["\']\s*\}(?=[\s\S]{0,60000}?axios)'),
    ("Backbone.js",         r'\.VERSION\s*=\s*' + _VER + _NEXT + r'\$\s*=\s*[\w$]+' + _NEXT + r'noConflict\s*='),
    ("Marionette",          r'\.Marionette\s*=\s*\{\s*\}' + _NEXT + r'VERSION\s*=\s*' + _VER),
    ("Marionette",          r'\.(?:FEATURES|Region)\s*=\s*[\w$]+' + _NEXT + r'VERSION\s*=\s*' + _VER + _NEXT + r'(?:DomApi|View)\s*='),
    ("backbone.radio",      r'\.Radio\s*=\s*\{\s*\}' + _NEXT + r'VERSION\s*=\s*' + _VER),
    ("Bootstrap",           r'\.VERSION\s*=\s*' + _VER + _NEXT + r'(?:TRANSITION_DURATION\s*=\s*150' + _NEXT + r')?prototype\.close\s*='),
    ("Bootstrap",           r'["\'`.]bs\.alert["\'`][\s\S]{0,2500}?\bkey\s*:\s*["\']VERSION["\']\s*,\s*get\s*:\s*function\s*\(\)\s*\{\s*return\s*' + _VER),
    ("Bootstrap",           r'\bstatic\s+get\s+VERSION\s*\(\)\s*\{\s*return\s*' + _VER + r'[\s\S]{0,250}?\bDATA_KEY\s*\(\)\s*\{\s*return\s*["\'`]bs\.'),
    ("Chart.js",            r'\bstatic\s+version\s*=\s*' + _VER + r'\s*;\s*static\s+getChart\s*='),
    ("Chart.js",            r'\bversion\s*:\s*\{\s*enumerable\s*:\s*[\w$!]+\s*,\s*value\s*:\s*' + _VER + r'\s*\}\s*,\s*getChart\s*:'),
    ("core-js",             r'\.push\(\s*\{\s*version\s*:\s*' + _VER + r'\s*,\s*mode\s*:'),
    ("core-js",             r'\bexports\s*=\s*\{\s*version\s*:\s*' + _LIT + r'\s*\}\s*[,;]\s*["\']?(?:typeof\s+[\w$]+\s*==\s*["\'])?number["\']'),
    ("CKEditor",            r'\btimestamp\s*:\s*["\'][^"\']*["\']\s*,\s*version\s*:\s*["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)[^"\']*["\']\s*,\s*revision\s*:'),
    ("CodeMirror",          r'\.fromTextArea\s*=[^;{}]{1,60}?[,;]\s*[\w$]{1,40}\.version\s*=\s*' + _VER),
    ("D3.js",               r'\{\s*version\s*:\s*["\'](?P<v>3\.[0-9]+\.[0-9]+)["\']\s*\}\s*[,;]\s*(?:var\s+)?[\w$]+\s*=\s*\[\]\.slice'),
    ("D3.js",               r'\.version\s*=\s*' + _VER + _NEXT + r'(?:bisect|voronoi|window)\s*='),
    ("DataTables",          r'\.version\s*=\s*' + _VER + _NEXT + r'settings\s*=\s*\[\]'),
    ("Dropzone",            r'\.version\s*=\s*' + _VER + _NEXT + r'options\s*=\s*\{\s*\}' + _NEXT + r'optionsForElement\s*='),
    ("ECharts",             r'\.version\s*=\s*' + _VER + _NEXT + r'(?:zrUtil\s*=|dependencies\s*=\s*\{\s*zrender)'),
    ("ECharts",             _LIT + r'\s*[,;]\s*(?:var\s+)?[\w$]+\s*=\s*\{\s*zrender\s*:'),
    ("Element UI",          r'\{\s*version\s*:\s*' + _VER + r'\s*,\s*locale\s*:[^,]{1,40}\.use\s*,\s*i18n\s*:'),
    ("Fabric.js",           r'\bfabric\s*=\s*fabric\s*\|\|\s*\{\s*version\s*:\s*' + _LIT),
    ("Firebase",            r'["\'`]firebase["\'`]\s*,\s*(?:[\w$]+\s*=\s*)?' + _LIT),
    ("Firebase",            r'\bSDK_VERSION\s*:\s*' + _VER + r'\s*,\s*INTERNAL\s*:'),
    ("froala",              r'\bVERSION\s*:\s*' + _VER + r'\s*,\s*INSTANCES\s*:'),
    ("FullCalendar",        r'\.version\s*=\s*' + _VER + _NEXT + r'internalApiVersion\s*='),
    ("gsap",                r'\.version\s*=\s*[\w$]+\.version\s*=\s*[\w$]+\.version\s*=\s*' + _LIT),
    ("Hammer.js",           r'\.VERSION\s*=\s*' + _VER + _NEXT + r'defaults\s*=\s*\{\s*domEvents\s*:'),
    ("Handlebars.js",       r'\b([\w$]{1,40})\.VERSION\s*=\s*' + _VER + r'\s*[,;](?:\s*(?:var|let|const)\s+[\w$]+\s*=\s*[0-9]+\s*;)?\s*\1\.COMPILER_REVISION\s*='),
    ("Highcharts",          r'\.product\s*=\s*["\']Highcharts["\']' + _NEXT + r'version\s*=\s*' + _VER),
    ("hls.js",              r'\bkey\s*:\s*["\']version["\']\s*,\s*get\s*:\s*function\s*\(\)\s*\{\s*return\s*' + _VER + r'\s*;?\s*\}\s*\}\s*,\s*\{\s*key\s*:\s*["\']Events["\']'),
    ("htmx",                r'\bversion\s*:\s*' + _VER + r'\s*\}\s*[,;]\s*(?:var\s+)?[\w$]+\s*=\s*\{\s*addTriggerHandler\s*:'),
    ("htmx",                r'\bparseInterval\s*:[^,{}]{1,40},\s*_\s*:[^,{}]{1,40},\s*version\s*:\s*' + _VER),
    ("immutable",           r'\{\s*version\s*:\s*' + _VER + r'\s*,\s*Collection\s*:'),
    ("jQuery Migrate",      r'\.migrateVersion\s*=\s*' + _VER),
    ("jQuery Mobile",       r'\.extend\(\s*[\w$]+\.mobile\s*,\s*\{\s*version\s*:\s*' + _LIT),
    ("jspdf",               r'\.API\s*=\s*\{\s*events\s*:\s*\[\]\s*\}' + _NEXT + r'version\s*=\s*' + _VER),
    ("jstree",              r'\.jstree\s*=\s*\{\s*version\s*:\s*' + _VER),
    ("jszip",               r'\.version\s*=\s*' + _VER + _NEXT + r'loadAsync\s*='),
    ("katex",               r'\bversion\s*:\s*' + _VER + r'\s*,\s*render\s*:\s*[\w$]+\s*,\s*renderToString\s*:'),
    ("Leaflet",             r'\.version\s*=\s*' + _VER + _NEXT + r'(?:videoOverlay\s*=|Control\s*=\s*[\w$]+' + _NEXT + r'control\s*=)'),
    ("Lodash",              r'\.VERSION\s*=\s*' + _VER + _NEXT + r'prototype\.(?:chain|toString)\s*='),
    ("luxon",               r'\.VERSION\s*=\s*' + _VER + _NEXT + r'Zone\s*='),
    ("mapbox-gl",           r'\bsdkIdentifier\s*:\s*["\']mapbox-gl-js["\']\s*,\s*sdkVersion\s*:\s*' + _VER),
    ("Materialize",         r'\.version\s*=\s*' + _VER + _NEXT + r'keys\s*=\s*\{\s*TAB\s*:'),
    ("Moment.js",           r'\b([\w$]{1,40})\.version\s*=\s*' + _VER + r'\s*[,;][^,;]{1,60}[,;]\s*\1\.fn\s*=\s*[\w$.]+\s*[,;]\s*\1\.min\s*='),
    ("moment-timezone",     r'\.version\s*=\s*' + _VER + _NEXT + r'dataVersion\s*='),
    ("mustache",            r'\bname\s*[:=]\s*["\']mustache\.js["\']\s*[,;]\s*(?:[\w$]+\.)?version\s*[:=]\s*' + _VER),
    ("Next.js",             r'\.next\s*=\s*\{\s*version\s*:\s*' + _VER),
    ("ol",                  r'\.util\s*=\s*\{\s*\}' + _NEXT + r'util\.VERSION\s*=\s*' + _VER),
    ("PDF.js",              r'["\']GetDocRequest["\']\s*,\s*\{\s*docId\s*:[^,]{1,40},\s*apiVersion\s*:\s*' + _VER),
    ("Quill",               r'(?:\bstatic\s+|\.)version\s*=\s*' + _VER + r'\s*[,;]\s*(?:static\s+|[\w$]+\.)imports\s*=\s*\{'),
    ("React",               r'\.use(?:State|Transition)\s*=\s*function\s*\([\w$]*\)\s*\{[^{}]{0,90}\}' + _NEXT + r'version\s*=\s*' + _VER),
    ("React DOM",           r'\bversion\s*:\s*' + _VER + r'\s*,\s*rendererPackageName\s*:\s*["\']react-dom["\']'),
    ("React DOM",           r'\buseHostTransitionStatus\(\)\s*;?\s*\}' + _NEXT + r'version\s*=\s*' + _VER),
    ("RequireJS",           r'\bversion\s*=\s*' + _LIT + r'\s*[,;][^;]{0,120}?\bjsSuffixRegExp\s*='),
    ("styled-components",   r'\bdata-styled-version\s*=\s*\\?["\'](?P<v>[0-9]+\.[0-9]+[\w.\-]*)\\?["\']'),
    ("summernote",          r'\.summernote\s*,\s*\{\s*version\s*:\s*' + _VER),
    ("swagger-ui-dist",     r'\bPACKAGE_VERSION\s*:\s*' + _LIT + r'\s*,\s*GIT_COMMIT\s*:'),
    ("sweetalert2",         r'\.DismissReason\s*=\s*[\w$]+' + _NEXT + r'version\s*=\s*' + _VER),
    ("toastr",              r'\bsuccess\s*:\s*[\w$]+\s*,\s*version\s*:\s*' + _VER + r'\s*,\s*warning\s*:'),
    ("uikit",               r'\.options\s*=\s*\{\s*\}' + _NEXT + r'version\s*=\s*' + _VER + r'[\s\S]{0,40}?["\']uk-'),
    ("Underscore.js",       r'\.VERSION\s*=\s*' + _VER + _NEXT + r'prototype\.value\s*=\s*function\s*\(\)\s*\{\s*return\s+this\._wrapped'),
    ("Underscore.js",       r'\.VERSION\s*=\s*' + _VER + r'\s*;\s*var\s+(?:[\w$]+\s*,\s*)?[\w$]+\s*=\s*function\s*\([\w$,\s]+\)\s*\{\s*if\s*\([^()]{5,30}\)\s*return\s+[\w$]+\s*;\s*switch'),
    ("Video.js",            r'\.VERSION\s*=\s*' + _VER + _NEXT + r'options\s*=\s*[\w$.]+' + _NEXT + r'getPlayers\s*='),
    ("Vue.js",              r'\b_instance\s*:\s*null\s*,\s*version\s*:\s*' + _VER + r'\s*,\s*get\s+config\b'),
    ("Vue.js",              r'\.vShow\s*=\s*[\w$]+' + _NEXT + r'version\s*=\s*' + _VER),
    ("Vue.js",              r'\.version\s*=\s*' + _VER + _NEXT + r'warn\s*=\s*[\w$]+' + _NEXT + r'watch\s*='),
    ("Vue.js",              _LIT + r'[^"\'`]{0,300}?\{\s*createComponentInstance\s*:'),
    ("Vue.js",              r'["\'](?:FunctionalRenderContext|\$ssrContext)["\']\s*,\s*\{[^;]{1,120}?\}\s*\)' + _NEXT + r'version\s*=\s*' + _VER),
    ("vue-router",          r'\.beforeRouteUpdate\s*=\s*[\w$]+\.created\s*;?\s*\}\s*\}' + _NEXT + r'version\s*=\s*' + _VER),
    ("vue-i18n",            r'\.NumberFormat[\s\S]{1,80}?\.install\s*=\s*[\w$]+' + _NEXT + r'version\s*=\s*' + _VER),
    ("vue-i18n",            r'\bversion\s*:\s*' + _VER + r'\s*,\s*locale\s*:[^,]{1,30},\s*fallbackLocale\s*:'),
    ("vue-i18n",            _LIT + r'\s*;\s*function\s+[\w$]+\(\)\s*\{[^{}]{0,80}__VUE_I18N_FULL_INSTALL__'),
    ("Vuetify",             r'\.installed\s*=\s*(?:!1|false)' + _NEXT + r'version\s*=\s*' + _VER),
    ("vuex",                r'(?:\binstall\s*:\s*[\w$]+\s*,\s*version\s*:\s*|\{\s*version\s*:\s*)' + _VER + r'\s*,\s*(?:Store\s*:|mapState\s*:)'),
    ("xlsx",                r'\bmake_xlsx_lib\([\w$]+\)\s*\{\s*[\w$]+\.version\s*=\s*' + _LIT),
    ("three.js",            r'\bdetail\s*:\s*\{\s*revision\s*:\s*(?:["\'](?P<v>[0-9]{2,3})[a-z]*["\']|(?P<ref>[A-Za-z_$][\w$]*))'),
    ("Alpine.js",           r'\bversion\s*:\s*' + _VER + r'\s*,\s*(?:flushAndStopDeferringMutations|pauseMutationObserver)\s*:'),
    ("Angular",             r'\.slice\(2\)\.join\(["\']\.["\']\)\s*;?\s*\}\s*\}[^"\']{0,60}?\bnew\s+[\w$]+\(\s*["\'](?P<v>[0-9]+\.[0-9]+\.[0-9]+[\w.\-]*)["\']'),
    ("AngularJS",           r'\.info\(\s*\{\s*angularVersion\s*:\s*' + _LIT),
    ("angular-material",    r'\.ngMaterial\s*=\s*\{\s*version\s*:\s*\{\s*full\s*:\s*' + _LIT),
    # posthog-js began as a mixpanel copy and kept the field; the major version differs
    ("mixpanel-browser",    r'\bLIB_VERSION\s*:\s*["\'](?P<v>2\.[0-9]+\.[0-9]+)["\']'),
    ("posthog-js",          r'\bLIB_VERSION\s*:\s*["\'](?P<v>1\.[0-9]+\.[0-9]+)["\']'),
    ("bootbox",             r'\.VERSION\s*=\s*' + _VER + r'\s*[,;][^;]{0,60}?\ben\s*:\s*\{\s*OK\s*:'),
    ("Bootstrap Datepicker", r'\.fn\.datepicker\.version\s*=\s*' + _LIT),
    ("bootstrap-select",    r'\.VERSION\s*=\s*' + _VER + _NEXT + r'DEFAULTS\s*=\s*\{\s*noneSelectedText'),
    ("bootstrap-table",     r'\bTHEME\s*:[^,]{1,60},\s*VERSION\s*:\s*' + _VER),
    # --- frameworks --------------------------------------------------------
    ("Bootstrap",           _LINE + r'Bootstrap\s+v([0-9][\w.\-]*)' + _FILE_VERSION),
    ("AngularJS",           r'full\s*:\s*["\']([0-9]+\.[0-9]+\.[0-9]+[\w.\-]*)["\'][^}]{0,80}(?:major|codeName)'),
    ("AngularJS",           r'AngularJS\s+v([0-9][\w.\-]*)'),
    ("Angular",             r'\bng-version=["\']([0-9][\w.\-]*)'),
    ("Angular",             r'@angular/core["\'][^}]{0,120}?["\']([0-9]+\.[0-9]+\.[0-9]+)["\']'),
    # the next banner line names the file: "@license React v16.13.1 / react-dom.production.min.js"
    ("React",               r'@license\s+React\s+v?([0-9][\w.\-]*)[\s*]+react(?:-jsx-(?:dev-)?runtime)?\.'),
    ("React",               r'reactVersion\s*[:=]\s*["\']([0-9][\w.\-]*)["\']'),
    ("React DOM",           r'react-dom["\'][^}]{0,80}?["\']([0-9]+\.[0-9]+\.[0-9]+)["\']'),
    ("Vue.js",              r'Vue\.js\s+v([0-9][\w.\-]*)'),
    ("Vue.js",              r'\bversion\s*[:=]\s*["\']([0-9]+\.[0-9]+\.[0-9]+)["\'][^;]{0,120}?__VUE'),
    ("Preact",              r'preact@([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Svelte",              r'svelte/internal["\'][\s\S]{0,120}?VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Nuxt",                r'__NUXT__[^;]{0,60}?version\s*:\s*["\']([0-9][\w.\-]*)["\']'),
    ("Polymer",             r'POLYMER_VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("lit-html",            r'lit-html/(?:development/)?lit-html\.js[^\n;]{0,200}?([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Ember.js",            r'Ember\.VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Backbone.js",         r'Backbone\.VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Knockout",            # "Ko.VERSION" is Hammer in one minified build, so the export that follows must match too
                            r'\b([\w$]{1,40})\.version\s*=\s*' + _LIT + r'\s*[,;]\s*\1\.\w+\(\s*["\']version["\']\s*,\s*\1\.version'),
    ("Dojo",                r'dojo\.version\s*=\s*\{[^}]{0,120}?major\s*:\s*([0-9]+)'),
    ("Ext JS",              r'Ext\.versions[\s\S]{0,120}?["\']([0-9]+\.[0-9]+\.[0-9]+)["\']'),
    ("Prototype.js",        r'Prototype\s*=\s*\{\s*Version\s*:\s*["\']([0-9][\w.\-]*)["\']'),
    ("MooTools",            r'MooTools\s*=\s*\{[^}]{0,80}version\s*:\s*["\']([0-9][\w.\-]*)["\']'),
    ("Alpine.js",           r'Alpine[\s\S]{0,80}?version\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("htmx",                r'htmx[\s\S]{0,80}?version\s*[:=]\s*["\']([0-9][\w.\-]*)["\']'),
    # --- utility libraries -------------------------------------------------
    # NOTE: `VERSION` is matched case-insensitively but must not be a property
    # access on a LONG identifier - that is how `CKEDITOR.version` was once
    # misread as Lodash. Short minified receivers (q.VERSION) are allowed.
    ("Lodash",              r'lodash[^\n]{0,400}?(?:^|[^.\w])(?:[A-Za-z$_]\w{0,3}\.)?VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Lodash",              r'@license\s+Lodash\s+v?([0-9][\w.\-]*)'),
    ("Underscore.js",       r'(?:^|[^.\w])(?:[A-Za-z$_]\w{0,3}\.)?VERSION\s*=\s*["\']([0-9][\w.\-]*)["\'][^\n]{0,300}?underscore'),
    ("Moment.js",           r'hooks\.version\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Moment.js",           r'moment\.version\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    # moment.min.js: the receiver is renamed, so anchor on the "_d = new Date(f(x))})" just before it.
    ("Moment.js",           r'\._d\s*=\s*new\s+Date\([\w$]+\([\w$]+\)\)\s*\}\)\s*,\s*[\w$]{1,3}\.version\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Axios",               r'axios/([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Axios",               r'(?:^|[^.\w])(?:[A-Za-z$_]\w{0,3}\.)?VERSION\s*[:=]\s*["\']([0-9][\w.\-]*)["\'][^\n]{0,200}?axios'),
    ("core-js",             r'core-js[@/]([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Babel polyfill",      r'@babel/polyfill[\s\S]{0,120}?([0-9]+\.[0-9]+\.[0-9]+)'),
    ("RequireJS",           r'\brequirejs\.version\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Modernizr",           r'Modernizr[\s\S]{0,120}?_version\s*[:=]\s*["\']([0-9][\w.\-]*)["\']'),
    ("Handlebars.js",       r'Handlebars\.VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    # --- UI / widgets ------------------------------------------------------
    ("DataTables",          _LINE + r'DataTables\s+([0-9]+\.[0-9]+\.[0-9]+)' + _FILE_VERSION),
    ("DataTables",          r'\bsVersion\s*:\s*["\']([0-9][\w.\-]*)["\']'),
    ("Select2",             r'Select2\s+([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Swiper",              r'Swiper\s+([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Slick Carousel",      r'\bSlick\s+v?([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Owl Carousel",        r'Owl Carousel\s+v?([0-9]+\.[0-9]+\.[0-9]+)'),
    ("toastr",              r'\btoastr\s*[-@]?\s*v([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Bootstrap Datepicker", r'bootstrap-datepicker\s+v?([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Font Awesome",        r'Font\s*Awesome\s+(?:Free|Pro)?\s*([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Hammer.js",           r'Hammer\.JS\s*[-@]?\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-\w+)?)'),
    ("Hammer.js",           r'Hammer\.VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Hammer.js",           r'\bHammer\b[^\n]{0,300}?(?:^|[^.\w])(?:[A-Za-z$_]\w{0,3}\.)?VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("Popper.js",           r'popper\.js[\s\S]{0,120}?version\s*[:=]\s*["\']([0-9][\w.\-]*)["\']'),
    # --- editors / media ---------------------------------------------------
    ("CKEditor",            r'CKEDITOR\.version\s*=\s*["\']([0-9][\w.\- ]*)["\']'),
    ("CKEditor 5",          r'ckeditor5[\s\S]{0,200}?["\']version["\']\s*:\s*["\']([0-9][\w.\-]*)["\']'),
    # HugeRTE forked TinyMCE and restarted at 1.0. shortcut: told apart by major version;
    # needs another marker once HugeRTE reaches 3.
    ("HugeRTE",             r'majorVersion\s*:\s*["\']([12])["\']\s*,\s*minorVersion\s*:\s*["\']([\w.]+)["\']'),
    ("TinyMCE",             r'majorVersion\s*:\s*["\']([3-9]|[0-9]{2})["\']\s*,\s*minorVersion\s*:\s*["\']([\w.]+)["\']'),
    ("Quill",               r'Quill[\s\S]{0,80}?version\s*[:=]\s*["\']([0-9][\w.\-]*)["\']'),
    ("Video.js",            r'videojs\.VERSION\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("PDF.js",              r'pdfjsVersion\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("MathJax",             r'MathJax[\s\S]{0,80}?version\s*[:=]\s*["\']([0-9][\w.\-]*)["\']'),
    # --- charts / maps / 3d -------------------------------------------------
    ("D3.js",               r'/\*!?\s*d3[\s\S]{0,40}?v([0-9][\w.\-]*)'),
    ("D3.js",               r'(?:^|[^.\w$]|\bd3\.)version\s*=\s*["\']([0-9]+\.[0-9]+\.[0-9]+)["\'][\s\S]{0,120}?d3\.'),
    ("Chart.js",            _LINE + r'Chart\.js\s+v?([0-9]+\.[\w.\-]*)' + _FILE_VERSION),
    # not "Highcharts.dateFormats ... Since v6.0.5": doc comments name older versions
    ("Highcharts",          r'Highcharts(?:\s+JS)?\s+v([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Highcharts",          r'product\s*:\s*["\']Highcharts["\']\s*,\s*version\s*:\s*["\']([0-9]+\.[0-9]+\.[0-9]+)'),
    ("ApexCharts",          r'ApexCharts[\s\S]{0,60}?v?([0-9]+\.[0-9]+\.[0-9]+)'),
    ("Leaflet",             r'/\*\s*@preserve[\s\S]{0,60}?Leaflet\s+([0-9][\w.\-]*)'),
    ("Leaflet",             r'\bversion\s*[:=]\s*["\']([0-9]+\.[0-9]+[\w.\-]*)["\'][\s\S]{0,80}?Leaflet'),
    ("three.js",            r'REVISION\s*=\s*["\']([0-9]{2,3}[a-z]?)["\']'),
    # --- security / crypto / sdks ------------------------------------------
    ("DOMPurify",           r'DOMPurify\.version\s*=\s*["\']([0-9][\w.\-]*)["\']'),
    ("DOMPurify",           r'(?:^|[^.\w])(?:[A-Za-z$_]\w{0,3}\.)?VERSION\s*=\s*["\']([0-9][\w.\-]*)["\'][^\n]{0,200}?DOMPurify'),
    ("crypto-js",           r'CryptoJS[^;()]{0,120}?\bversion\s*[:=]\s*["\']([0-9][\w.\-]*)["\']'),
    ("jsrsasign",           r'jsrsasign[\s\S]{0,80}?([0-9]+\.[0-9]+\.[0-9]+)'),
    ("sm-crypto",           r'sm-crypto[\s\S]{0,80}?([0-9]+\.[0-9]+\.[0-9]+)'),
    # Firebase and others also set SDK_VERSION
    ("Sentry Browser SDK",  r'\bSDK_VERSION\s*=\s*["\']([0-9][\w.\-]*)["\'][\s\S]{0,2000}?sentry'),
    ("Sentry Browser SDK",  r'["\'`]sentry\.javascript\.[^;]{0,200}?\bversion\s*:\s*' + _VER),
    ("Socket.IO client",    r'socket\.io-client[\s\S]{0,200}?["\']([0-9]+\.[0-9]+\.[0-9]+)["\']'),
]

# Internal brands that survive minification. R2: these identify a component with
# confidence but usually carry NO version, because production builds strip the
# version registration. Reported at medium confidence so they survive the common
# --min-confidence medium filter.
MARKERS = [
    ("lit-html",               r'_\$litType\$|_\$litDirective\$|_\$litStatic\$|<!--\?lit\$'),
    ("lit-element",            r'_\$litElement\$|litElementPolyfillSupport|litElementHydrateSupport'),
    ("@lit/reactive-element",  r'reactiveElementPolyfillSupport|litPropertyMetadata'),
    ("Lit SSR",                r'<!--lit-part|<!--/lit-part'),
    ("Stencil",                r'__stencil_|stencil-hydrate|__stencil_getAssetPath'),
    ("Preact",                 r'__PREACT_DEVTOOLS__|preact/hooks'),
    ("SolidJS",                r'_\$createComponent|solid-js/web'),
    ("Svelte",                 r'__svelte_meta|\$\$invalidate'),
    ("styled-components",      r'__styled-components__|sc-component-id'),
    ("Emotion",                r'__EMOTION_|data-emotion'),
    ("Web Components polyfill", r'webcomponents-(?:bundle|loader|ce|sd)'),
    ("Alpine.js",              r'__x_|Alpine\.start\('),
    ("Firebase",               r'firebaseio\.com|firebase-app\.js|__FIREBASE_DEFAULTS__'),
    ("Stripe.js",              r'js\.stripe\.com'),
    ("reCAPTCHA",              r'google\.com/recaptcha'),
    ("Cloudflare Turnstile",   r'challenges\.cloudflare\.com/turnstile'),
]

# Weakest tier: the technology is present, no version, often inferable anyway.
PRESENCE = [
    ("webpack (bundler)",  r'webpackChunk|__webpack_require__|webpackJsonp'),
    ("Vite (bundler)",     r'/@vite/client|__vite__|vite/modulepreload-polyfill'),
    ("Next.js",            r'__NEXT_DATA__|/_next/static/'),
    ("Nuxt",               r'__NUXT__|/_nuxt/'),
    ("Angular",            r'ng-version=|platformBrowserDynamic'),
    ("React",              r'__REACT_DEVTOOLS_GLOBAL_HOOK__|react-dom\.production'),
    ("Vue.js",             r'__VUE_DEVTOOLS_GLOBAL_HOOK__|__VUE__'),
    ("jQuery",             r'jQuery\.fn|\$\.fn\.jquery'),
    ("Sentry",             r'sentry-cdn|@sentry/browser'),
    ("WordPress",          r'/wp-content/|/wp-includes/'),
    ("Drupal",             r'Drupal\.settings|/sites/default/files/'),
    ("SharePoint",         r'_spPageContextInfo|/_layouts/15/'),
    ("ASP.NET WebForms",   r'__VIEWSTATE|__doPostBack'),
]

HEADER_SIGS = {
    "server": "Server", "x-powered-by": "X-Powered-By",
    "x-aspnet-version": "ASP.NET", "x-aspnetmvc-version": "ASP.NET MVC",
    "x-generator": "X-Generator", "x-drupal-cache": "Drupal",
    "x-shopify-stage": "Shopify", "x-nextjs-cache": "Next.js",
    "x-litespeed-cache": "LiteSpeed",
}

# Banner text and signature names disagree on spelling; fold onto one row.
CANONICAL = {
    "hammer": "Hammer.js", "hammerjs": "Hammer.js", "slick": "Slick Carousel",
    "jquery": "jQuery", "jquery ui": "jQuery UI", "jquery migrate": "jQuery Migrate",
    # retire.js tracks these widgets apart from jQuery UI, with advisories of their own
    "jquery ui dialog": "jQuery UI Dialog", "jquery ui autocomplete": "jQuery UI Autocomplete",
    "jquery ui tooltip": "jQuery UI Tooltip",
    "lodash": "Lodash", "underscore": "Underscore.js", "moment": "Moment.js",
    "handlebars": "Handlebars.js", "backbone": "Backbone.js", "ember": "Ember.js",
    "dompurify": "DOMPurify", "bootstrap": "Bootstrap", "angularjs": "AngularJS",
    "vue": "Vue.js", "d3": "D3.js", "three": "three.js", "react": "React",
    "react-dom": "React DOM", "ckeditor": "CKEditor", "tinymce": "TinyMCE",
    "select2": "Select2", "swiper": "Swiper", "leaflet": "Leaflet",
    "datatables": "DataTables", "modernizr": "Modernizr", "knockout": "Knockout",
    "lithtml": "lit-html", "litelement": "lit-element", "polymer": "Polymer",
    "preact": "Preact", "stencil": "Stencil", "solid-js": "SolidJS",
    "prototype": "Prototype.js", "mootools": "MooTools", "requirejs": "RequireJS",
    "chart": "Chart.js", "video": "Video.js", "popper": "Popper.js",
    # package, CDN and banner spellings of the same product
    "angular": "Angular", "angular.js": "AngularJS", "twitter bootstrap": "Bootstrap",
    "datepicker for bootstrap": "Bootstrap Datepicker", "bootstrap datepicker": "Bootstrap Datepicker",
    "jqueryui": "jQuery UI", "jquery ui dist": "jQuery UI", "jquery validate": "jQuery Validate",
    "jquery validation": "jQuery Validate", "jquery validation plugin": "jQuery Validate",
    "jquery javascript library": "jQuery", "jquery mobile": "jQuery Mobile",
    # in a page Socket.IO is always the client; "socket.io" on npm is the server
    "socket.io": "Socket.IO client", "socket.io-client": "Socket.IO client",
    "datatable": "DataTables", "datatables.net": "DataTables", "jquery.datatables": "DataTables",
    "highlight": "highlight.js", "highlightjs": "highlight.js", "lo-dash": "Lodash",
    "highcharts js": "Highcharts", "quill editor": "Quill", "uaparser": "ua-parser-js",
    "vuerouter": "vue-router", "vuei18n": "vue-i18n", "font awesome free": "Font Awesome",
    "font awesome pro": "Font Awesome", "knockout javascript library": "Knockout",
    "bluebird build": "bluebird", "backbone.marionette": "Marionette", "marionettejs": "Marionette",
    "nextjs": "Next.js", "next": "Next.js", "threejs": "three.js", "alpinejs": "Alpine.js",
    "reactdom": "React DOM", "react-dom-server": "React DOM", "react-dom-server-legacy": "React DOM",
    "react-dom-test-utils": "React DOM", "react-jsx-runtime": "React", "react-jsx-dev-runtime": "React",
    "slick carousel": "Slick Carousel", "echarts": "ECharts", "sweetalert2": "sweetalert2",
    "firebase": "Firebase", "axios": "Axios", "quill": "Quill", "videojs": "Video.js",
    "chart.js": "Chart.js", "pdf": "PDF.js", "pdfjs dist": "PDF.js", "hugerte": "HugeRTE",
    "highstock js": "Highcharts", "highmaps js": "Highcharts", "highcharts gantt js": "Highcharts",
    "d3js.org": "D3.js", "cryptojs": "crypto-js", "cropper.js": "cropperjs", "bootstrapvue": "bootstrap-vue",
    "selectpicker": "bootstrap-select", "froala_editor": "froala", "fullcalendar standard bundle": "FullCalendar",
    "masonry packaged": "Masonry", "isotope packaged": "Isotope", "flickity packaged": "Flickity",
    "quasar framework": "quasar", "jquery cookie plugin": "jquery.cookie",
    # window names seen by the live-page sweep
    "tweenlite": "gsap", "tweenmax": "gsap", "timelinelite": "gsap", "timelinemax": "gsap",
    "mapboxgl": "mapbox-gl", "nv": "nvd3", "signalr": "@microsoft/signalr", "plotly": "plotly.js",
    "foundation": "foundation-sites",
}
# Each Bootstrap plugin file has a banner of its own: "Bootstrap tab.js v5.3.3".
CANONICAL.update(("bootstrap " + p, "Bootstrap") for p in (
    "alert button carousel collapse dropdown modal offcanvas popover scrollspy tab toast "
    "tooltip util index base component").split())

REGISTRY_NAMES = {
    "litHtml": "lit-html", "litElement": "lit-element",
    "reactiveElement": "@lit/reactive-element",
}

CONFIDENCE_ORDER = {"high": 0, "medium": 1, "low": 2}

# =========================================================================== regexes
RE_PKG_JSON = re.compile(
    r'\{[^{}]{0,200}?"name"\s*:\s*"(@?[\w.\-/]{1,80})"[^{}]{0,400}?"version"\s*:\s*"([0-9][\w.\-+]{0,40})"', re.S)
RE_PKG_JSON_REV = re.compile(
    r'\{[^{}]{0,200}?"version"\s*:\s*"([0-9][\w.\-+]{0,40})"[^{}]{0,400}?"name"\s*:\s*"(@?[\w.\-/]{1,80})"', re.S)
# Bundlers inline package.json without quotes on the keys, and minifiers put a scoped name
# next to its version: name:"@aws-sdk/client-s3",version:"3.670.0" / a="@azure/msal-browser",b="3.26.1".
# Scoped names only: name:"menu",version:"1.2.0" is ordinary application data.
RE_PKG_PAIR = re.compile(
    r'["\'`](@[a-z0-9][\w.\-]{0,40}/[\w.\-]{1,60})["\'`]\s*,\s*'
    r'(?:[^{}]{0,300}?\bversion\s*:\s*|[\w$]{1,40}\s*=\s*)?["\'`]([0-9]+\.[0-9]+\.[0-9]+[\w.\-]*)["\'`]')
# webpack module federation: register("react","18.2.0",()=>...)
RE_PKG_SHARE = re.compile(
    r'\(\s*["\']((?:@[\w.\-]+/)?[\w.\-]{2,60})["\']\s*,\s*["\']([0-9]+\.[0-9]+\.[0-9]+[\w.\-]*)["\']\s*,'
    r'\s*[(]?(?:\(\s*\)\s*=>|function\s*\(\s*\))')
# "@license React v16.13.1" heads react-dom, react-is and scheduler too; the next line says which.
RE_BANNER_FILE = re.compile(r'^[\s*]*([a-z][a-z\-]{1,40})\.[\w.\-]*js\b')
RE_BANNER = re.compile(
    r'(?:/\*!?\**|\*|//|@license|@preserve)\s*(?:@license\s+)?'
    r'([A-Za-z][A-Za-z0-9 ._\-]{1,40}?)\s+[-@ ]?\s*v(?:ersion)?[\s.:]*'
    r'([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+]\w[\w.\-]{0,30})?)' + _FILE_VERSION, re.I)
RE_BANNER_BARE = re.compile(
    r'(?:/\*[!*]|^[ \t]*\*|//!?)[ \t]*'
    r'([A-Z][A-Za-z0-9._\-]{1,30}(?:[ \t][A-Z][A-Za-z0-9._\-]{1,20}){0,3})'
    r'[ \t]+v?([0-9]{1,3}\.[0-9]+\.[0-9]+(?:[-+]\w[\w.\-]{0,30})?)' + _FILE_VERSION, re.M)
# Runtime version registries, e.g. (globalThis.litHtmlVersions ??= []).push("2.8.0").
# Must not span statements: an earlier version reached across `apiVersions ...` into
# an unrelated `cacheVersions.push("20240101")` and invented a component.
RE_REGISTRY = re.compile(
    r'(?:globalThis|window|self|[\w$]{1,3})\s*[.\[]\s*["\']?([A-Za-z_$][\w$]{1,40}?)Versions'
    r'["\']?[^;\n]{0,300}?\.push\(\s*["\']([0-9]+\.[0-9]+(?:\.[0-9]+)?[\w.\-]*)["\']')
RE_GLOBAL_VERSION = re.compile(
    r'\b([A-Z][A-Za-z0-9_]{2,24})\.(?:version|VERSION)\s*=\s*["\']([0-9][\w.\-]*)["\']')
RE_NPM_AT = re.compile(
    r'(?:^|[\s"\'/(])((?:@[\w.\-]+/)?[\w.\-]{2,40})@([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][\w.]{1,20})?)\b')
RE_NODE_MODULES = re.compile(r'node_modules[\\/]+((?:@[\w.\-]+[\\/]+)?[\w.\-]+)')
RE_CDNJS = re.compile(r'/ajax/libs/([\w.\-]+)/([0-9][\w.\-]*)/', re.I)
# /bootstrap/4.3.1/js/bootstrap.min.js: the folder and the file carry the same name.
RE_DIR_VER = re.compile(
    r'/([a-z][\w\-]{1,40}?)(?:\.?js)?/v?([0-9]+\.[0-9]+(?:\.[0-9]+)?[\w.\-]*)/(?:[\w\-]+/){0,3}'
    r'\1(?:\.js)?(?:[.\-](?:min|slim|bundle|all|pkgd|umd|esm|global|prod|production|runtime|common|full|browser))*'
    r'\.(?:m?js|css)(?:$|\?)', re.I)
RE_FILENAME_VER = re.compile(
    r'/([A-Za-z][\w.\-]{1,40}?)[-._]v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)(?:\.min)?(?:\.m?js|\.css)(?:$|\?)', re.I)
RE_QS_VER = re.compile(r'[?&](?:ver|version|v)=([0-9][\w.\-]{1,30})')
RE_SOURCEMAP = re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+)')
RE_META_GEN = re.compile(
    r'<meta[^>]*name\s*=\s*["\']generator["\'][^>]*content\s*=\s*["\']([^"\']+)', re.I)
RE_NG_VERSION = re.compile(r'\bng-version\s*=\s*["\']([0-9][^"\']*)', re.I)
VER_SUFFIX_JUNK = re.compile(
    r'[.\-_](?:min|slim|dev|prod|esm|umd|cjs|js|css|map|pack|bundle|module)$', re.I)

def resolve_ref(text, ref, before, number=r'[0-9]+\.[0-9]+[\w.\-]*'):
    """Version held in a minified variable: the nearest earlier 'ref = "x.y"'.
    shortcut: nearest assignment, not scope-aware; a reused short name in another
    scope can point at the wrong string, so the value must still look like a version."""
    if not ref:
        return ""
    rx = re.compile(r'(?:^|[^\w$.])' + re.escape(ref) + r'\s*=\s*["\'`](' + number + r')["\'`]')
    last = None
    for m in rx.finditer(text, 0, before):
        last = m
    return last.group(1) if last else ""


SIG_COMPILED = [(n, re.compile(p, re.I)) for n, p in SIGNATURES]
MARKER_COMPILED = [(n, re.compile(p)) for n, p in MARKERS]
PRESENCE_COMPILED = [(n, re.compile(p)) for n, p in PRESENCE]


def load_extra_signatures(path):
    """Merge a user signature pack. Returns (added, error_or_None).

    Format: {"signatures": [["Name", "regex with (version) group"], ...],
             "markers":    [["Name", "regex"], ...]}
    """
    try:
        f = io.open(path, "r", encoding="utf-8", errors="replace")
        try:
            data = json.load(f)
        finally:
            f.close()
    except Exception as exc:
        return 0, str(exc)
    added = 0
    for name, pat in data.get("signatures") or []:
        try:
            SIG_COMPILED.append((name, re.compile(pat, re.I)))
            added += 1
        except Exception:
            pass
    for name, pat in data.get("markers") or []:
        try:
            MARKER_COMPILED.append((name, re.compile(pat)))
            added += 1
        except Exception:
            pass
    return added, None


# =========================================================================== helpers
def canon(name):
    n = (name or "").strip()
    for key in (n.lower(), n.lower().replace(".js", "").strip(),
                n.lower().replace(".js", "").replace("-", " ").strip()):
        if key in CANONICAL:
            return CANONICAL[key]
    return n


def registry_name(raw):
    if raw in REGISTRY_NAMES:
        return REGISTRY_NAMES[raw]
    return re.sub(r'(?!^)(?=[A-Z])', '-', raw).lower()


def clean_version(v):
    """Strip build-flavour suffixes greedy patterns pick up: 3.4.1.min -> 3.4.1."""
    v = (v or "").strip().strip(".-_ ")
    prev = None
    while prev != v:
        prev = v
        v = VER_SUFFIX_JUNK.sub("", v).strip(".-_")
    return v


def ver_key(v):
    out = []
    v = str(v or "").split("+")[0]           # "+..." is build metadata, not order: 1.8.3+sha.5 == 1.8.3
    base, dash, pre = v.partition("-")
    pre_at = len([p for p in re.split(r'[._]', base) if p]) if dash and base.replace(".", "").isdigit() else -1
    for p in re.split(r'[.\-_]', v):
        if p.isdigit():
            # a number right after the first dash is a pre-release too: 1.8.3-1 < 1.8.3
            out.append((-2 if len(out) == pre_at else 0, int(p), ""))
        elif p:
            out.append((-1, 0, p.lower()))   # text below a missing part: 3.0.0-rc1 < 3.0.0
    return out


_VER_PAD = (0, 0, "")


def ver_cmp(a, b):
    """-1, 0 or 1. A missing part counts as zero, so 2.0 == 2.0.0: a fix in
    "2.0.0" covers a site on "2.0". A text part sorts below zero, so a pre-release
    comes before its release. The JavaScript and Java engines do the same."""
    ka, kb = ver_key(a), ver_key(b)
    for i in range(max(len(ka), len(kb))):
        x = ka[i] if i < len(ka) else _VER_PAD
        y = kb[i] if i < len(kb) else _VER_PAD
        if x != y:
            return -1 if x < y else 1
    return 0


def ver_lt(a, b):
    return ver_cmp(a, b) < 0


def ver_ge(a, b):
    return ver_cmp(a, b) >= 0


def line_col(text, pos):
    line = text.count("\n", 0, pos) + 1
    return line, pos - text.rfind("\n", 0, pos)


def snippet(text, pos, width=110):
    s = text[max(0, pos - 30):pos + width].replace("\n", " ").replace("\r", " ")
    return re.sub(r'\s{2,}', ' ', s).strip()[:180]


def settle(component, version):
    """Canonical name and version, for the libraries whose name or number needs both.

    npm's "angular" is AngularJS 1.x; Angular 2+ is @angular/core.
    three.js calls release 0.124.0 "124", which sorted above every fix."""
    name = canon(component)
    if name == "Angular" and (re.match(r'[01]\.', version) or
                              (not version and (component or "").strip() == "angular")):
        name = "AngularJS"
    if name == "three.js" and re.match(r'[0-9]{2,3}(?:dev)?$', version):
        version = "0.%s.0" % re.sub(r'\D', '', version)
    if name == "React DOM":                  # the released 18.3.1 calls itself "18.3.1-next-f1338f8080-20240426"
        version = re.sub(r'-next-[0-9a-f]+-[0-9]+$', '', version)
    return name, version


def finding(component, version, path, line, col, evidence, method, confidence):
    name, version = settle(component, clean_version(version))
    return {"component": name, "version": version,
            "file": path, "line": line, "col": col, "evidence": evidence,
            "method": method, "confidence": confidence, "vulns": []}


# =========================================================================== detect
DEFAULT_SCAN_LIMIT = 4000000
# Ceiling on distinct versions reported per signature. Two or three copies of one
# library in a bundle is normal; a dozen means a runaway pattern, not a finding.
MAX_SIG_VERSIONS = 12


def detect(text, path, do_presence=True, scan_limit=None):
    """All static detectors over one blob of text. Returns a list of finding dicts."""
    if not text:
        return []
    text = _u(text)
    cap = scan_limit or DEFAULT_SCAN_LIMIT
    if len(text) > cap:
        text = text[:cap]
    out = []

    def add(name, ver, pos, method, conf):
        ln, col = line_col(text, pos)
        out.append(finding(name, ver, path, ln, col, snippet(text, pos), method, conf))

    # 1. library signatures. EVERY distinct version, not just the first match: a
    # concatenated vendor bundle routinely ships two copies of one library, and
    # taking only the first hid the vulnerable one entirely (R1).
    for name, rx in SIG_COMPILED:
        vers_seen = set()
        named = "v" in rx.groupindex
        for m in rx.finditer(text):
            if named:
                ref = m.group("ref") if "ref" in rx.groupindex else ""
                ver = m.group("v") or (resolve_ref(text, ref, m.start(), "[0-9]{2,3}")
                                       if name == "three.js" else resolve_ref(text, ref, m.start()))
                if not ver:
                    continue
            else:
                groups = [g for g in m.groups() if g]
                ver = ".".join(groups) if len(groups) > 1 else (groups[0] if groups else "")
            if ver in vers_seen:
                continue
            vers_seen.add(ver)
            add(name, ver, m.start(), "signature", "high" if ver else "medium")
            if len(vers_seen) >= MAX_SIG_VERSIONS:
                break

    # 2. embedded package.json fragments, both key orders
    for m in RE_PKG_JSON.finditer(text):
        add(m.group(1), m.group(2), m.start(), "package.json", "high")
    for m in RE_PKG_JSON_REV.finditer(text):
        add(m.group(2), m.group(1), m.start(), "package.json", "high")

    for rx in (RE_PKG_PAIR, RE_PKG_SHARE):
        for m in rx.finditer(text):
            add(m.group(1), m.group(2), m.start(), "package.json", "high")

    # 3. runtime version registries (Lit and anything using the same idiom)
    for m in RE_REGISTRY.finditer(text):
        add(registry_name(m.group(1)), m.group(2), m.start(), "global-registry", "high")

    # 4. version assigned onto a named global (Polymer.version, Quill.version...)
    for m in RE_GLOBAL_VERSION.finditer(text):
        name = m.group(1)
        if name.lower() in GENERIC_NAME_BLOCKLIST or (name.isupper() and len(name) > 12):
            continue
        # Bootstrap 3 versions each of its parts (Affix.VERSION, Alert.VERSION); 'bs.affix' marks them
        if "bs." + name.lower() in text:
            name = "Bootstrap"
        add(name, m.group(2), m.start(), "global-version", "high")

    # 5. license banners, "Name v1.2.3"
    for m in RE_BANNER.finditer(text):
        name = m.group(1).strip(" -*/:")
        first = name.split()[0].lower() if name.split() else ""
        if name.lower() == "react":
            f = RE_BANNER_FILE.search(text[m.end():m.end() + 80])
            name = f.group(1) if f else name
        if len(name) >= 2 and first not in GENERIC_NAME_BLOCKLIST and re.match(r'^[A-Za-z]', name):
            add(name, m.group(2), m.start(), "banner", "medium")

    # 6. bare banners, "Slick 1.8.1" with no v prefix
    for m in RE_BANNER_BARE.finditer(text):
        name = m.group(1).strip(" -*/:")
        ver = m.group(2)
        first = name.split()[0].lower() if name.split() else ""
        try:
            major = int(ver.split(".")[0])
        except ValueError:
            continue
        if first not in GENERIC_NAME_BLOCKLIST and len(name) >= 2 and major <= 999:
            add(name, ver, m.start(), "banner", "medium")

    # 7. pkg@version tokens (CDN paths, sourcemap paths, comments)
    for m in RE_NPM_AT.finditer(text):
        name = m.group(1)
        if (name.lower() in GENERIC_NAME_BLOCKLIST
                or name.lower().startswith(("http", "www"))
                or ("@" in name and not name.startswith("@"))):
            continue
        add(name, m.group(2), m.start(), "pkg@version", "medium")

    # 8. internal brand markers - component identified, version usually absent (R2)
    for name, rx in MARKER_COMPILED:
        m = rx.search(text)
        if m:
            add(name, "", m.start(), "marker", "medium")

    # 9. presence only
    if do_presence:
        for name, rx in PRESENCE_COMPILED:
            m = rx.search(text)
            if m:
                add(name, "", m.start(), "presence", "low")
    return out


def detect_path(url):
    """Version hints from the URL or filename itself."""
    out = []
    if not url:
        return out
    m = RE_CDNJS.search(url)
    if m:
        out.append(finding(m.group(1), m.group(2), url, 1, 1, url[:160], "cdn-path", "high"))
    else:
        m = RE_DIR_VER.search(url)
        if m:
            out.append(finding(m.group(1), m.group(2), url, 1, 1, url[:160], "cdn-path", "medium"))
    m = RE_FILENAME_VER.search(url)
    if m:
        out.append(finding(m.group(1), m.group(2), url, 1, 1, url[:160], "filename", "medium"))
    m = RE_QS_VER.search(url)
    if m:
        base = url.split("?")[0].rsplit("/", 1)[-1] or url
        out.append(finding("asset:" + base, m.group(1), url, 1, 1, url[:160], "?ver=", "low"))
    for m in RE_NODE_MODULES.finditer(url):
        pkg = m.group(1).replace("\\", "/")
        out.append(finding(pkg, "", url, 1, 1, url[:160], "url:node_modules", "medium"))
    for m in RE_NPM_AT.finditer(url):
        if any(h in url for h in ("unpkg.com", "jsdelivr.net", "esm.sh", "skypack", "jspm")):
            out.append(finding(m.group(1), m.group(2), url, 1, 1, url[:160], "cdn-pkg@ver", "high"))
    return out


def detect_headers(url, headers):
    """headers: dict of lowercased name -> value."""
    out = []
    for hk, label in HEADER_SIGS.items():
        if hk in (headers or {}):
            val = str(headers[hk])[:120]
            m = re.search(r'([0-9]+(?:\.[0-9]+){1,3})', val)
            out.append(finding("%s: %s" % (label, val.split("/")[0][:40]),
                               m.group(1) if m else "", url, 1, 1,
                               "%s: %s" % (hk, val), "header", "medium"))
    return out


# <meta name="generator"> names a product in free text. Keep the product name only:
# "Powered by Slider Revolution 5.4.8.1 - ..." is "Slider Revolution", not "Powered".
RE_GEN_PREFIX = re.compile(r'^\s*(?:powered|built|made|generated|created)\s+(?:by|with|using)\s+', re.I)
RE_GEN_STOP = re.compile(r'\s+v?\.?\d|\s+ver(?:sion)?\b|\s+[-|(\u2013]|[;,|(]', re.I)


def generator_name(content):
    """'Powered by Slider Revolution 5.4.8.1 - ...' -> 'Slider Revolution'."""
    rest = RE_GEN_PREFIX.sub("", content or "").strip()
    name = RE_GEN_STOP.split(rest, 1)[0].strip()
    if not name or len(name) > 40:
        name = rest.split()[0] if rest.split() else ""
    return name


def detect_html_extras(body, url):
    """meta generator and ng-version, which only appear in HTML."""
    out = []
    if not body:
        return out
    for m in RE_META_GEN.finditer(body):
        val = m.group(1)
        mv = re.search(r'([0-9]+(?:\.[0-9]+){0,3})', val)
        ln, col = line_col(body, m.start())
        out.append(finding(generator_name(val), mv.group(1) if mv else "", url, ln, col,
                           val[:120], "meta-generator", "high"))
    for m in RE_NG_VERSION.finditer(body):
        ln, col = line_col(body, m.start())
        out.append(finding("Angular", m.group(1), url, ln, col,
                           "ng-version attribute", "html-attr", "high"))
    return out


# Client-side redirects. An HTTP client follows 3xx for you, but a login or SSO
# flow commonly hops through a meta-refresh or a JS assignment, and those pages
# carry their own scripts. Each hop is a page that must be fingerprinted in its
# own right - landing on the final page only is how whole libraries get missed.
RE_META_REFRESH = re.compile(
    r'<meta[^>]+http-equiv\s*=\s*["\']?refresh["\']?[^>]*content\s*=\s*'
    r'["\']?\s*[0-9.]*\s*;?\s*url\s*=\s*([^"\'>\s]+)', re.I)
RE_META_REFRESH_REV = re.compile(
    r'<meta[^>]+content\s*=\s*["\']?\s*[0-9.]*\s*;?\s*url\s*=\s*([^"\'>\s]+)[^>]*'
    r'http-equiv\s*=\s*["\']?refresh', re.I)
RE_JS_REDIRECT = re.compile(
    r'(?:window|top|self|parent|document)?\.?location'
    r'(?:\.href|\.pathname)?\s*=\s*["\']([^"\']{1,500})["\']', re.I)
RE_JS_REDIRECT_CALL = re.compile(
    r'location\s*\.\s*(?:replace|assign)\s*\(\s*["\']([^"\']{1,500})["\']', re.I)


def extract_redirects(body):
    """Redirect targets declared inside an HTML/JS body (meta refresh, JS location).

    Returns a set of raw, possibly relative, URL strings. The caller resolves them
    against the page URL and decides whether to follow.
    """
    out = set()
    if not body:
        return out
    for rx in (RE_META_REFRESH, RE_META_REFRESH_REV, RE_JS_REDIRECT, RE_JS_REDIRECT_CALL):
        for m in rx.finditer(body):
            t = (m.group(1) or "").strip()
            # skip assignments that are not navigations
            if not t or t.startswith(("#", "javascript:", "data:", "mailto:")):
                continue
            if t in ("/", ""):
                continue
            out.add(t)
    return out


def detect_sourcemap(body, map_url, max_sources=4000):
    """Sourcemaps are the best static inventory source.

    Returns (findings, [(source_name, source_text), ...]) - the caller runs detect()
    over each returned source so line numbers point into the original file.
    """
    out, extra = [], []
    try:
        sm = json.loads(body)
    except Exception:
        return out, extra
    if not isinstance(sm, dict):
        return out, extra
    sources = sm.get("sources") or []
    contents = sm.get("sourcesContent") or []
    pkgs = {}
    for s in sources[:max_sources]:
        s = str(s)
        for m in RE_NODE_MODULES.finditer(s):
            pkgs.setdefault(m.group(1).replace("\\", "/"), s)
        mv = RE_NPM_AT.search(s)
        if mv:
            out.append(finding(mv.group(1), mv.group(2), map_url, 1, 1, s[:160],
                               "map:source-path", "high"))
    for pkg in pkgs:
        out.append(finding(pkg, "", map_url, 1, 1, pkgs[pkg][:160],
                           "map:node_modules", "medium"))
    for i, c in enumerate(contents[:max_sources]):
        if c:
            name = str(sources[i]) if i < len(sources) else "%s#%d" % (map_url, i)
            extra.append((name, c))
    return out, extra


def detect_browser_json(data, label=None):
    """Runtime components captured by jsinv-collect.js in the browser (R3).

    Returns (findings, resource_urls).
    """
    findings, urls = [], []
    if not isinstance(data, dict):
        return findings, urls
    page = label or data.get("url") or "browser"
    for c in data.get("components") or []:
        try:
            name = (c.get("name") or "").strip()
        except AttributeError:
            continue
        if not name:
            continue
        ver = clean_version(c.get("version") or "")
        findings.append(finding(name, ver, "%s [browser runtime]" % page, 1, 1,
                                c.get("source") or "runtime read", "runtime",
                                "high" if ver else "medium"))
    for u in data.get("scripts") or []:
        if isinstance(u, STRING_TYPES) and str(u).startswith("http"):
            urls.append(str(u))
    return findings, urls


# =========================================================================== retire
# ===================================================================== severity
# Different databases spell severity differently: retire.js uses low/medium/high,
# the GitHub Advisory Database (via OSV) uses LOW/MODERATE/HIGH/CRITICAL, Snyk uses
# low/medium/high/critical, and some records carry only a CVSS vector or score.
# Everything is normalised to one scale so a row can be sorted and reported.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", ""]
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "": 5}
SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium",
                  "low": "Low", "info": "Info", "": "-"}
_SEV_ALIASES = {
    "critical": "critical", "crit": "critical",
    "high": "high", "important": "high", "severe": "high",
    "medium": "medium", "moderate": "medium", "mod": "medium",
    "low": "low", "minor": "low",
    "info": "info", "informational": "info", "none": "info", "negligible": "info",
}

# CVSS v3.0/v3.1 base-score metric weights, from the specification.
_CVSS_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges Required is weighted differently when Scope is Changed.
_CVSS_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27},
            "C": {"N": 0.85, "L": 0.68, "H": 0.50}}


def _cvss_roundup(value):
    """The spec's Roundup: round to one decimal, always upward.

    Plain math.ceil(x * 10) / 10 misreports scores that land exactly on a tenth,
    because the float is a hair above or below it.
    """
    i = int(round(value * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000.0) + 1) / 10.0


def cvss_base_score(vector):
    """CVSS v3.x base score from a vector string, or None if unparseable.

    OSV and GHSA records very often carry only the vector and no numeric score.
    Without this, a 9.8 Critical was reported with no severity at all and sorted
    below Info, which is the worst place for it to land.
    """
    if not vector:
        return None
    parts = {}
    for item in str(vector).split("/"):
        if ":" in item:
            k, v = item.split(":", 1)
            parts[k.strip().upper()] = v.strip().upper()
    if "AV" not in parts:
        return None
    scope = parts.get("S", "U")
    try:
        av = _CVSS_W["AV"][parts["AV"]]
        ac = _CVSS_W["AC"][parts["AC"]]
        pr = _CVSS_PR[scope][parts["PR"]]
        ui = _CVSS_W["UI"][parts["UI"]]
        conf = _CVSS_W["C"][parts["C"]]
        integ = _CVSS_W["I"][parts["I"]]
        avail = _CVSS_W["A"][parts["A"]]
    except KeyError:
        return None
    iss = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = (impact + exploitability) * (1.08 if scope == "C" else 1.0)
    return _cvss_roundup(min(raw, 10.0))


def severity_from_cvss(score):
    """CVSS v3 qualitative bands."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return ""
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "info"


def normalize_severity(value, cvss_score=None, cvss_vector=None):
    """Return one of: critical, high, medium, low, info, '' (unknown)."""
    v = (value or "")
    if not isinstance(v, STRING_TYPES):
        v = str(v)
    v = v.strip().lower()
    if v in _SEV_ALIASES:
        return _SEV_ALIASES[v]
    if cvss_score is not None:
        sev = severity_from_cvss(cvss_score)
        if sev:
            return sev
    # a bare numeric severity, e.g. "7.5"
    try:
        return severity_from_cvss(float(v))
    except (TypeError, ValueError):
        pass
    # a CVSS vector, either passed explicitly or handed to us as the value itself
    for vec in (cvss_vector, value):
        sev = severity_from_cvss(cvss_base_score(vec))
        if sev:
            return sev
    return ""


def severity_rank(value):
    return SEVERITY_RANK.get(normalize_severity(value), 5)


def severity_label(value):
    return SEVERITY_LABEL.get(normalize_severity(value), "-")


def max_severity(vulns):
    """Highest severity across a list of vuln dicts."""
    best = ""
    for v in vulns or []:
        if severity_rank(v.get("severity")) < severity_rank(best):
            best = normalize_severity(v.get("severity"))
    return best


# retire.js and OSV write 999-style versions (2.999.999, 999.999.999) for "no fixed release".
NO_FIX = re.compile(r'(?:^|\.)9{3,}(?:\.|$)')


def make_vuln(severity, cve, summary, below="", at_or_above="", info="",
              source="", vuln_id="", cvss_score=None, cvss_vector=""):
    return {"severity": normalize_severity(severity, cvss_score, cvss_vector),
            "severity_label": severity_label(normalize_severity(severity, cvss_score, cvss_vector)),
            "cve": cve or "", "summary": (summary or "")[:300],
            "below": "" if not below or NO_FIX.search(below) else below,
            "atOrAbove": at_or_above or "", "info": info or "", "source": source or "",
            "id": vuln_id or "", "cvss_score": cvss_score, "cvss_vector": cvss_vector or ""}


# Display name -> npm package name. OSV and Snyk are keyed by package name, so a
# lookup needs the real npm identifier, not the pretty name shown in the report.
NPM_NAMES = {
    "jquery": "jquery", "jquery ui": "jquery-ui", "jquery migrate": "jquery-migrate",
    "lodash": "lodash", "underscore.js": "underscore", "moment.js": "moment",
    "hammer.js": "hammerjs", "dompurify": "dompurify", "bootstrap": "bootstrap",
    "angularjs": "angular", "angular": "@angular/core", "react": "react",
    "react dom": "react-dom", "vue.js": "vue", "preact": "preact",
    "backbone.js": "backbone", "handlebars.js": "handlebars", "ember.js": "ember-source",
    "knockout": "knockout", "d3.js": "d3", "chart.js": "chart.js",
    "highcharts": "highcharts", "apexcharts": "apexcharts", "leaflet": "leaflet",
    "three.js": "three", "axios": "axios", "core-js": "core-js",
    "select2": "select2", "swiper": "swiper", "slick carousel": "slick-carousel",
    "owl carousel": "owl.carousel", "toastr": "toastr", "datatables": "datatables.net",
    "ckeditor": "ckeditor4", "ckeditor 5": "ckeditor5", "tinymce": "tinymce",
    "quill": "quill", "video.js": "video.js", "pdf.js": "pdfjs-dist",
    "mathjax": "mathjax", "lit-html": "lit-html", "lit-element": "lit-element",
    "@lit/reactive-element": "@lit/reactive-element", "polymer": "@polymer/polymer",
    "socket.io client": "socket.io-client", "crypto-js": "crypto-js",
    "jsrsasign": "jsrsasign", "sm-crypto": "sm-crypto", "popper.js": "popper.js",
    "modernizr": "modernizr", "requirejs": "requirejs", "prototype.js": "prototypejs",
    "mootools": "mootools", "sentry browser sdk": "@sentry/browser",
    "font awesome": "font-awesome", "next.js": "next", "nuxt": "nuxt",
    "svelte": "svelte", "solidjs": "solid-js", "stencil": "@stencil/core",
    "styled-components": "styled-components", "emotion": "@emotion/react",
    "alpine.js": "alpinejs", "htmx": "htmx.org", "jquery validate": "jquery-validation",
    "jquery file upload": "blueimp-file-upload", "bootstrap datepicker": "bootstrap-datepicker",
    # retire.js component names that differ from the npm package OSV files them under
    "nextjs": "next", "threejs": "three", "highlightjs": "highlight.js",
    "jquery.datatables": "datatables.net", "jquery-ui-dialog": "jquery-ui",
    "jquery ui dialog": "jquery-ui", "jquery ui tooltip": "jquery-ui", "jquery ui autocomplete": "jquery-ui",
    "jquery-ui-tooltip": "jquery-ui", "jquery-ui-autocomplete": "jquery-ui",
    "froala": "froala-editor", "mustache.js": "mustache",
    "marionette": "backbone.marionette", "jquery mobile": "jquery-mobile", "hugerte": "hugerte",
    "firebase": "firebase", "echarts": "echarts", "element ui": "element-ui", "fabric.js": "fabric",
    "vuetify": "vuetify", "codemirror": "codemirror", "materialize": "materialize-css",
    "fullcalendar": "fullcalendar", "dropzone": "dropzone", "dojo": "dojo", "chosen": "chosen-js", "masonry": "masonry-layout",
    "isotope": "isotope-layout", "adminlte": "admin-lte", "lightbox": "lightbox2", "intro.js": "intro.js",
    "tippy.js": "tippy.js", "pixi.js": "pixi.js", "wow": "wow.js", "clipboard.js": "clipboard",
    "selectize.js": "selectize", "flickity": "flickity",
}
# Already npm names. Listed so the SBOM knows they are not a guess (npm_purl).
NPM_NAMES.update((n, n) for n in (
    "angular-material", "backbone.radio", "bluebird", "bootbox", "bootstrap-select", "bootstrap-table",
    "bootstrap-vue", "cropperjs", "foundation-sites", "gsap", "highlight.js", "hls.js", "immutable",
    "jquery.cookie", "jspdf", "jstree", "jszip", "katex", "luxon", "mapbox-gl", "mixpanel-browser",
    "moment-timezone", "mustache", "nvd3", "ol", "plotly.js", "posthog-js", "quasar", "summernote",
    "swagger-ui-dist", "sweetalert2", "ua-parser-js", "uikit", "vue-i18n", "vue-router", "vuex", "xlsx",
    "zrender"))


def npm_name(component):
    """Best-guess npm package name for a display component name."""
    c = (component or "").strip()
    low = c.lower()
    if low in NPM_NAMES:
        return NPM_NAMES[low]
    if c.startswith("@"):            # already a scoped package
        return c
    # already looks like an npm id (lowercase, hyphens, no spaces)
    if re.match(r'^[a-z0-9][\w.\-]*$', c):
        return c
    return low.replace(" ", "-").replace(".js", "")


# jquery-3f4a5b6c.js carries a build hash, not a version (retire.js has the same guard).
RE_HASHISH = re.compile(r'^[0-9a-f]{7,}$')


class RetireDB(object):
    """retire.js signature repository: extra signatures plus CVE mapping."""

    VER_TOKEN = u"§§version§§"
    # filecontentreplace: "/regex/$1.$2/" builds the version from several groups.
    RE_REPLACE = re.compile(r'^/(.*[^\\])/([^/]+)/$', re.S)

    def __init__(self, path):
        f = io.open(path, "r", encoding="utf-8", errors="replace")
        try:
            raw = json.load(f)
        finally:
            f.close()
        self.path = path
        self.data = dict((k, v) for k, v in raw.items() if not k.startswith("-"))
        self.filecontent, self.filename, self.uri, self.replace = [], [], [], []
        self.hashes, self.index, self.npm = {}, {}, {}
        for name in self.data:
            entry = self.data[name]
            for v in self._variants(name):
                self.index.setdefault(v, name)
            if entry.get("npmname") and entry["npmname"] not in self.data:
                self.npm.setdefault(entry["npmname"], name)
            ex = entry.get("extractors", {}) or {}
            for pat in ex.get("filecontent", []) or []:
                c = self._compile(pat)
                if c:
                    self.filecontent.append((name, c))
            for pat in ex.get("filename", []) or []:
                c = self._compile("^(?:%s)$" % pat, re.I)   # whole name, as retire.js does
                if c:
                    self.filename.append((name, c))
            for pat in ex.get("uri", []) or []:
                c = self._compile(pat, re.I)
                if c:
                    self.uri.append((name, c))
            for spec in ex.get("filecontentreplace", []) or []:
                m = self.RE_REPLACE.match(spec)
                c = self._compile(m.group(1)) if m else None
                if c:
                    self.replace.append((name, c, m.group(2)))
            for h in (ex.get("hashes", {}) or {}):
                self.hashes[h.lower()] = (name, ex["hashes"][h])

    @staticmethod
    def _variants(name):
        n = name.strip().lower()
        out = set([n])
        # retire.js drops the dot in ".js": Prototype.js is "prototypejs" there.
        for cand in (n.replace(".js", ""), n.replace(".js", "js"), n.replace(" ", "-"),
                     n.replace(" ", ""), n.replace("-", ""), n.replace("_", "-")):
            if cand:
                out.add(cand)
        return out

    def _compile(self, pat, flags=0):
        """File content is matched with case, as retire.js does: its patterns rely on it."""
        try:
            return re.compile(pat.replace(self.VER_TOKEN, u"([0-9][0-9a-z_.\\-]+)"), flags)
        except Exception:
            return None

    def resolve(self, name):
        """Map a display name (Lodash, jQuery Migrate) onto a retire.js key."""
        if name in self.data:
            return name
        for v in self._variants(name):
            if v in self.index:
                return self.index[v]
        return self.npm.get(npm_name(name))

    def vulns_for(self, name, version):
        key = self.resolve(name)
        entry = self.data.get(key) if key else None
        if not entry or not version:
            return []
        out = []
        for v in entry.get("vulnerabilities", []) or []:
            below, above = v.get("below"), v.get("atOrAbove")
            if below and not ver_lt(version, below):
                continue
            if above and not ver_ge(version, above):
                continue
            if version in (v.get("excludes") or []):
                continue
            ident = v.get("identifiers", {}) or {}
            out.append(make_vuln(v.get("severity"), ", ".join(ident.get("CVE") or []),
                                 ident.get("summary") or ident.get("bug") or "",
                                 below=below or "", at_or_above=above or "",
                                 info=(v.get("info") or [""])[0], source="retire",
                                 vuln_id=(ident.get("githubID")
                                          or ("retire.js #%s" % ident["retid"] if ident.get("retid") else "")
                                          or ("issue #%s" % ident["issue"] if ident.get("issue") else ""))))
        return out

    def scan(self, url, body, sha1=None):
        out = []
        if sha1 is None and body and self.hashes:
            try:
                sha1 = hashlib.sha1(body.encode("utf-8")).hexdigest()
            except Exception:
                sha1 = None
        if sha1 and sha1.lower() in self.hashes:
            name, ver = self.hashes[sha1.lower()]
            out.append(finding(name, ver, url, 1, 1, "sha1=" + sha1, "retire:hash", "high"))
        if body:
            body = body.replace("\r\n", "\n")          # retire.js patterns expect LF
            rules = [(n, rx, "$1") for n, rx in self.filecontent] + self.replace
            for name, rx, tmpl in rules:
                seen = set()
                # every copy in the file, not only the first: the second may be the old one
                for m in rx.finditer(body):
                    ver = re.sub(r"\$(\d)", lambda g: (m.group(int(g.group(1))) or "")
                                 if int(g.group(1)) <= rx.groups else "", tmpl)
                    if ver in seen:
                        continue
                    seen.add(ver)
                    ln, col = line_col(body, m.start())
                    out.append(finding(name, ver, url, ln, col, snippet(body, m.start()),
                                       "retire:content", "high" if ver else "medium"))
                    if len(seen) >= MAX_SIG_VERSIONS:
                        break
        base = (url or "").split("?")[0].rsplit("/", 1)[-1]
        for name, rx in self.filename:
            m = rx.search(base)
            if m and not RE_HASHISH.match(m.group(1) if m.groups() else ""):
                ver = m.group(1) if m.groups() else ""
                out.append(finding(name, ver, url, 1, 1, base, "retire:filename",
                                   "high" if ver else "low"))
        for name, rx in self.uri:
            m = rx.search(url or "")
            if m and not RE_HASHISH.match(m.group(1) if m.groups() else ""):
                ver = m.group(1) if m.groups() else ""
                out.append(finding(name, ver, url, 1, 1, (url or "")[:160], "retire:uri",
                                   "high" if ver else "low"))
        return out


def attach_vulns(findings, retire):
    if not retire:
        return findings
    for f in findings:
        if f["version"] and not f["vulns"]:
            f["vulns"] = retire.vulns_for(f["component"], f["version"])
    return findings


# ================================================================== OSV / Snyk
class OsvDB(object):
    """OSV.dev data (Google Open Source Vulnerabilities; aggregates GHSA).

    Free, no authentication, and bulk-downloadable, which matters on an engagement
    where the testing host has no outbound access:

        curl -sO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
        unzip -q all.zip -d osv-npm/

    Then point --osv-dir at osv-npm/ (or pass the .zip directly).

    Severity comes from database_specific.severity (GHSA: LOW/MODERATE/HIGH/
    CRITICAL) or from a CVSS_V3 score, normalised to our scale either way.
    """

    def __init__(self, path=None):
        self.by_package = {}
        self.count = 0
        self.path = path
        if path:
            self.load(path)

    # -- loading ---------------------------------------------------------
    def load(self, path):
        if os_path_isdir(path):
            self._load_dir(path)
        elif str(path).lower().endswith(".zip"):
            self._load_zip(path)
        else:
            self._load_file(path)
        return self.count

    def _load_dir(self, path):
        import os as _os
        for root, _dirs, files in _os.walk(path):
            for fn in files:
                if fn.lower().endswith(".json"):
                    self._load_file(_os.path.join(root, fn))

    def _load_zip(self, path):
        import zipfile
        zf = zipfile.ZipFile(path)
        try:
            for name in zf.namelist():
                if not name.lower().endswith(".json"):
                    continue
                try:
                    self.add_record(json.loads(_u(zf.read(name))))
                except Exception:
                    continue
        finally:
            zf.close()

    def _load_file(self, path):
        try:
            f = io.open(path, "r", encoding="utf-8", errors="replace")
            try:
                data = json.load(f)
            finally:
                f.close()
        except Exception:
            return
        # a single record, a list of records, or {"vulns": [...]} from the API
        if isinstance(data, dict) and "vulns" in data:
            data = data["vulns"]
        if isinstance(data, list):
            for rec in data:
                self.add_record(rec)
        else:
            self.add_record(data)

    @staticmethod
    def compact(rec):
        """Only the fields matching and reporting use - the same cut as
        OsvDB.compact in the extension's vulndb.js. The npm archive holds over
        230,000 records; kept whole they cost hundreds of MB."""
        if not isinstance(rec, dict) or not rec.get("id"):
            return None
        # MAL- records are malicious packages squatting a name; a page global called "esri"
        # is not one of them. A withdrawn advisory is a retraction or a duplicate.
        if str(rec["id"]).startswith("MAL-") or rec.get("withdrawn"):
            return None
        affected = []
        for aff in rec.get("affected") or []:
            pkg = aff.get("package") or {}
            eco = (pkg.get("ecosystem") or "").lower()
            if not pkg.get("name") or (eco and eco != "npm"):
                continue
            ranges = []
            for rng in aff.get("ranges") or []:
                events = [e for e in (rng.get("events") or [])
                          if "introduced" in e or "fixed" in e or "last_affected" in e]
                if events:
                    ranges.append({"type": rng.get("type"), "events": events})
            entry = {"package": {"name": pkg["name"], "ecosystem": "npm"}}
            if ranges:
                entry["ranges"] = ranges
            versions = aff.get("versions")
            # Keep the list whenever there is no range to match on, however long.
            if isinstance(versions, list) and (not ranges or len(versions) <= 400):
                entry["versions"] = versions
            affected.append(entry)
        if not affected:
            return None
        out = {"id": rec["id"],
               "aliases": [a for a in (rec.get("aliases") or [])
                           if str(a).startswith("CVE-")],
               "summary": (rec.get("summary") or rec.get("details") or "")[:240],
               "affected": affected}
        dbs = rec.get("database_specific") or {}
        if dbs.get("severity"):
            out["database_specific"] = {"severity": dbs["severity"]}
        for s in rec.get("severity") or []:
            if (s.get("type") or "").upper().startswith("CVSS"):
                out["severity"] = [{"type": s.get("type"), "score": s.get("score")}]
                break
        return out

    def add_record(self, rec):
        rec = self.compact(rec)
        if rec is None:
            return
        for aff in rec.get("affected") or []:
            pkg = (aff.get("package") or {})
            name = pkg.get("name")
            eco = (pkg.get("ecosystem") or "").lower()
            if not name or (eco and eco != "npm"):
                continue
            self.by_package.setdefault(name.lower(), []).append((rec, aff))
            self.count += 1

    # -- matching --------------------------------------------------------
    @staticmethod
    def _affects(aff, version):
        """True if `version` falls inside this affected range."""
        versions = aff.get("versions") or []
        if versions and version in versions:
            return True
        ranges = aff.get("ranges") or []
        if not ranges:
            return bool(versions) and version in versions
        for rng in ranges:
            if (rng.get("type") or "").upper() not in ("SEMVER", "ECOSYSTEM", ""):
                continue
            # one range can open and close more than once; the npm export lists events in version order
            events = rng.get("events") or []
            hit = not any("introduced" in ev for ev in events)
            for ev in events:
                if "introduced" in ev:
                    hit = hit or ev["introduced"] == "0" or ver_ge(version, ev["introduced"])
                if "fixed" in ev and ver_ge(version, ev["fixed"]):
                    hit = False
                if "last_affected" in ev and ver_cmp(version, ev["last_affected"]) > 0:
                    hit = False
            if hit:
                return True
        return False

    @staticmethod
    def _severity(rec):
        dbs = rec.get("database_specific") or {}
        sev = dbs.get("severity")
        score = None
        vector = ""
        for s in rec.get("severity") or []:
            if (s.get("type") or "").upper().startswith("CVSS"):
                vector = s.get("score") or ""
                break
        # a numeric score may live in database_specific on some feeds
        for key in ("cvss_score", "score"):
            if isinstance(dbs.get(key), (int, float)):
                score = dbs[key]
                break
        if score is None and vector:
            score = cvss_base_score(vector)
        return normalize_severity(sev, score, vector), score, vector

    @staticmethod
    def _fixed_version(aff, version):
        """The first fix above this version: 4.1.0 needs 4.3.1, not the 3.x branch's 3.4.1."""
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev and ver_lt(version, ev["fixed"]):
                    return ev["fixed"]
        return ""

    def vulns_for(self, component, version):
        if not version:
            return []
        name = npm_name(component).lower()
        out, seen = [], set()
        for rec, aff in self.by_package.get(name, []):
            if rec["id"] in seen or not self._affects(aff, version):
                continue
            seen.add(rec["id"])
            sev, score, vector = self._severity(rec)
            cves = [a for a in (rec.get("aliases") or []) if str(a).startswith("CVE-")]
            out.append(make_vuln(sev, ", ".join(cves) or "",
                                 rec.get("summary") or rec.get("details") or "",
                                 below=self._fixed_version(aff, version), info="",
                                 source="osv", vuln_id=rec["id"],
                                 cvss_score=score, cvss_vector=vector))
        return out


class SnykDB(object):
    """Snyk vulnerability data.

    Snyk's database is proprietary and is NOT publicly downloadable, so nothing is
    bundled here. Two supported routes, both using your own Snyk access:

      1. An export you generate yourself, e.g. `snyk test --json > snyk.json`
         (also accepts the `vulnerabilities: [...]` shape from Snyk's API).
      2. A simple hand-maintained map:
         {"lodash": [{"severity": "high", "id": "SNYK-JS-LODASH-567746",
                      "title": "Prototype Pollution", "fixedIn": ["4.17.19"],
                      "identifiers": {"CVE": ["CVE-2020-8203"]}}]}

    Live API lookups need a token and are performed by the caller, not here.
    """

    def __init__(self, path=None):
        self.by_package = {}
        self.count = 0
        self.path = path
        if path:
            self.load(path)

    def load(self, path):
        f = io.open(path, "r", encoding="utf-8", errors="replace")
        try:
            data = json.load(f)
        finally:
            f.close()
        self.ingest(data)
        return self.count

    def ingest(self, data):
        records = []
        if isinstance(data, dict):
            if isinstance(data.get("vulnerabilities"), list):
                records = data["vulnerabilities"]
            elif isinstance(data.get("issues"), dict):
                records = (data["issues"].get("vulnerabilities") or [])
            else:
                # plain {package: [vulns]} mapping
                for pkg in data:
                    if isinstance(data[pkg], list):
                        for v in data[pkg]:
                            self._add(pkg, v)
                return self.count
        elif isinstance(data, list):
            records = data
        for v in records:
            pkg = v.get("packageName") or v.get("package") or v.get("moduleName") or ""
            if pkg:
                self._add(pkg, v)
        return self.count

    def _add(self, pkg, v):
        self.by_package.setdefault(str(pkg).lower(), []).append(v)
        self.count += 1

    @staticmethod
    def _version_affected(v, version):
        """Snyk records carry semver ranges; support the common simple forms."""
        rng = v.get("semver") or {}
        specs = rng.get("vulnerable") if isinstance(rng, dict) else None
        if isinstance(specs, STRING_TYPES):
            specs = [specs]
        if not specs:
            # fall back to fixedIn: vulnerable if below the lowest fixed version
            fixed = v.get("fixedIn") or []
            if fixed:
                return any(ver_lt(version, f) for f in fixed)
            # Neither a range nor a fixed version: the record cannot say which
            # versions are affected. Claiming "all of them" put a false Critical
            # in front of a client, which costs more than a missed Low.
            return False
        for spec in specs:
            spec = str(spec).strip()
            ok = True
            for part in re.split(r'\s+', spec):
                m = re.match(r'^(<=|>=|<|>|=)?\s*v?([0-9][\w.\-+]*)$', part)
                if not m:
                    ok = False
                    break
                op, ref = m.group(1) or "=", m.group(2)
                if op == "<" and not ver_lt(version, ref):
                    ok = False
                elif op == "<=" and ver_cmp(version, ref) > 0:
                    ok = False
                elif op == ">" and not ver_cmp(version, ref) > 0:
                    ok = False
                elif op == ">=" and not ver_ge(version, ref):
                    ok = False
                elif op == "=" and ver_cmp(version, ref) != 0:
                    ok = False
                if not ok:
                    break
            if ok:
                return True
        return False

    def vulns_for(self, component, version):
        if not version:
            return []
        name = npm_name(component).lower()
        out = []
        for v in self.by_package.get(name, []):
            if not self._version_affected(v, version):
                continue
            ident = v.get("identifiers") or {}
            cves = ident.get("CVE") or []
            fixed = v.get("fixedIn") or []
            out.append(make_vuln(v.get("severity"), ", ".join(cves),
                                 v.get("title") or v.get("description") or "",
                                 below=(sorted(fixed, key=cmp_to_key(ver_cmp))[0] if fixed else ""),
                                 info=(v.get("url") or ""), source="snyk",
                                 vuln_id=v.get("id") or "",
                                 cvss_score=v.get("cvssScore")))
        return out


def os_path_isdir(path):
    try:
        import os as _os
        return _os.path.isdir(path)
    except Exception:
        return False


class VulnStore(object):
    """Merges several vulnerability databases behind one lookup.

    Sources are queried in order and results merged, de-duplicated by CVE (falling
    back to the advisory id). When two sources disagree on severity the higher one
    wins, because under-reporting severity in a pentest report is the worse error.
    """

    def __init__(self):
        self.sources = []        # list of (label, object with vulns_for)

    def add(self, label, db):
        if db is not None:
            self.sources.append((label, db))
        return self

    def replace(self, label, db):
        """Swap in a newer copy of a source (a reload or an update) instead of
        stacking a second one. One assignment, so a reader mid-lookup on another
        thread sees either the old list or the new one."""
        self.sources = [(l, d) for l, d in self.sources if l != label] + \
            ([(label, db)] if db is not None else [])
        return self

    def __len__(self):
        return len(self.sources)

    def labels(self):
        return [label for label, _ in self.sources]

    def vulns_for(self, component, version):
        merged = {}
        for label, db in self.sources:
            try:
                found = db.vulns_for(component, version) or []
            except Exception:
                continue
            for v in found:
                v = dict(v)
                v["source"] = v.get("source") or label
                # Key on the FIRST CVE, not the joined string: one source listing
                # "CVE-A, CVE-B" and another listing "CVE-A" are the same advisory
                # and must not produce two rows.
                cves = [c.strip().upper() for c in (v.get("cve") or "").split(",") if c.strip()]
                key = cves[0] if cves else ("id:" + (v.get("id") or v.get("summary", "")[:40]))
                prev = merged.get(key)
                if prev is None:
                    merged[key] = v
                    continue
                # keep the higher severity and the richer record
                if severity_rank(v["severity"]) < severity_rank(prev["severity"]):
                    prev["severity"] = v["severity"]
                    prev["severity_label"] = severity_label(v["severity"])
                if len(v.get("cve") or "") > len(prev.get("cve") or ""):
                    prev["cve"] = v["cve"]
                if not prev.get("below") and v.get("below"):
                    prev["below"] = v["below"]
                if not prev.get("summary") and v.get("summary"):
                    prev["summary"] = v["summary"]
                srcs = set((prev.get("source") or "").split("+")) | set([v["source"]])
                prev["source"] = "+".join(sorted(s for s in srcs if s))
        out = list(merged.values())
        out.sort(key=lambda v: (severity_rank(v["severity"]), v.get("cve") or ""))
        return out


# =========================================================================== rollup
def consolidate(findings, collapse=True):
    """Group into one row per (component, version), best location first."""
    groups = {}
    for f in findings:
        name = canon(f["component"])
        key = (name.lower(), f["version"])
        g = groups.get(key)
        if g is None:
            g = {"component": name, "version": f["version"], "confidence": f["confidence"],
                 "methods": set(), "locations": [], "vulns": [], "origins": set()}
            groups[key] = g
        g["methods"].add(f["method"])
        g["origins"].add(f.get("origin", "static"))
        if CONFIDENCE_ORDER[f["confidence"]] < CONFIDENCE_ORDER[g["confidence"]]:
            g["confidence"] = f["confidence"]
        if len(g["locations"]) < 300:
            g["locations"].append({"file": f["file"], "line": f["line"], "col": f["col"],
                                   "evidence": f["evidence"], "method": f["method"]})
        for v in f["vulns"]:
            if v not in g["vulns"]:
                g["vulns"].append(v)

    rank = {"runtime": 0, "package.json": 0, "retire:hash": 0, "global-registry": 1,
            "signature": 1, "retire:content": 1, "global-version": 1,
            "map:source-path": 2, "cdn-path": 2, "banner": 3}
    rows = list(groups.values())
    versioned = set()
    for g in rows:
        g["locations"].sort(key=lambda l: rank.get(l["method"], 5))
        if g["version"]:
            versioned.add(g["component"].lower())
            versioned.add(g["component"].lower().replace(".js", "").replace(" ", ""))
    kept = []
    for g in rows:
        if collapse and not g["version"]:
            base = g["component"].lower()
            if base in versioned or base.replace(".js", "").replace(" ", "") in versioned:
                continue
        kept.append(g)
    kept.sort(key=lambda g: (g["component"].lower(), ver_key(g["version"] or "0")))
    return kept


def filter_rows(rows, min_confidence="low", only_versioned=False):
    out = []
    for r in rows:
        if CONFIDENCE_ORDER[r["confidence"]] > CONFIDENCE_ORDER[min_confidence]:
            continue
        if only_versioned and not r["version"]:
            continue
        out.append(r)
    return out


# =========================================================================== render
def clean_cell(s, limit=60):
    """One line, no table-breaking characters, hard length cap."""
    s = re.sub(r'[\r\n\t]+', ' ', _u(s) if s else "")
    s = s.replace("|", "/").replace("`", "'")
    s = re.sub(r'\s{2,}', ' ', s).strip()
    if len(s) > limit:
        s = s[:max(4, limit - 3)] + "..."
    return s


def csv_text(s, limit=300):
    """A CSV cell kept verbatim apart from line breaks: the CSV writer quotes
    commas and quotes properly, so none of the Markdown escaping applies here."""
    s = re.sub(r'[\r\n]+', ' ', _u(s) if s else "").strip()
    return s[:max(4, limit - 3)] + "..." if len(s) > limit else s


_FORMULA_START = (u"=", u"+", u"-", u"@", u"\t", u"\r")


def csv_safe(value):
    """Neutralise spreadsheet formulas. Component names and evidence come from the
    target (a generator meta tag, a banner), so a hostile site could otherwise
    plant =HYPERLINK(...) or =cmd|... in the report a tester opens in Excel."""
    if isinstance(value, (int, float)) or value is None:
        return value
    value = _u(value) if isinstance(value, bytes) else value
    if value and value != u"-" and value.startswith(_FORMULA_START):
        return u"'" + value
    return value


def csv_line(cells):
    """One RFC 4180 line: every cell formula-safe, quoted when it needs to be."""
    out = []
    for c in cells:
        c = csv_safe(c)
        c = u"" if c is None else (c if not isinstance(c, (int, float)) else u"%s" % c)
        c = _u(c) if isinstance(c, bytes) else c
        if any(ch in c for ch in (u",", u'"', u"\r", u"\n")) or c != c.strip():
            c = u'"%s"' % c.replace(u'"', u'""')
        out.append(c)
    return u",".join(out)


def csv_document(rows):
    """The whole CSV export, CRLF line ends. Write it with encoding "utf-8-sig":
    the BOM is what makes Excel read UTF-8 instead of the local code page."""
    return u"".join(csv_line(r) + u"\r\n" for r in csv_rows(rows))


def md_text(s, limit=60):
    """A Markdown table cell or heading: clean_cell plus escaping for the
    characters that would turn a target-supplied name into markup or HTML."""
    s = clean_cell(s, limit)
    s = s.replace(u"\\", u"\\\\")
    for ch in (u"*", u"_", u"[", u"]", u"#"):
        s = s.replace(ch, u"\\" + ch)
    return s.replace(u"<", u"&lt;").replace(u">", u"&gt;")


# =========================================================================== discovery
# What a page can load next, for the CLI's crawl and the Python Burp extension's
# active scan. The Java build has its own port (burp/.../Discover.java).

# Quotes are optional in HTML, and minifiers drop them: <script src=/app.js>.
_ATTR = r'\s*=\s*(?:(["\'])(.*?)\1|([^\s"\'>]+))'
RE_SCRIPT_SRC = re.compile(r'<script\b[^>]*?\bsrc' + _ATTR, re.I | re.S)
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
RE_ASSET_SUFFIX = re.compile(r'\.(?:m?js|css|json|map)(?:\?|$)', re.I)
RE_HEX_HASH = re.compile(r'[0-9a-f]{8,32}\Z')

# Files that enumerate everything an app can load, including routes never visited.
MANIFEST_PATHS = [
    "/asset-manifest.json", "/build-manifest.json", "/manifest.json",
    "/static/asset-manifest.json", "/static/js/manifest.json", "/assets/manifest.json",
    "/precache-manifest.js", "/sw.js", "/service-worker.js", "/serviceworker.js",
    "/mix-manifest.json", "/rev-manifest.json", "/webpack-assets.json",
    "/.vite/manifest.json", "/dist/.vite/manifest.json", "/build/manifest.json",
]


def extract_links(body, kind, crawl_pages=True, reexports=True):
    """Raw, possibly relative, links in a body. kind: html, js, css, json, map or other.

    crawl_pages: follow <a href> too. reexports: follow "export ... from".
    """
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
        for rx in (RE_ES_IMPORT, RE_DYN_IMPORT, RE_REQUIRE, RE_IMPORTSCRIPTS,
                   RE_WORKER) + ((RE_EXPORT_FROM,) if reexports else ()):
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
    m = RE_SOURCEMAP.search(body)
    if m and not m.group(1).startswith("data:"):
        links.add(m.group(1))
    return links


def extract_manifest_assets(body):
    """Asset paths from an asset-manifest, precache manifest or service worker."""
    out = set()
    if not body:
        return out
    try:
        stack = [json.loads(body)]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                stack.extend(cur.values())
            elif isinstance(cur, list):
                stack.extend(cur)
            elif isinstance(cur, STRING_TYPES) and RE_ASSET_SUFFIX.search(cur):
                out.add(cur)
        return out  # JSON keys are names ("742.chunk.js"), not paths: skip the sweep
    except Exception:
        pass
    for m in re.finditer(r'["\']([^"\']{2,300}?\.(?:m?js|css|json|map)(?:\?[^"\']{0,80})?)["\']', body):
        out.add(m.group(1))
    return out


def webpack_chunk_paths(body):
    """Lazily loaded chunk paths, rebuilt from the webpack runtime's id->name and
    id->hash maps. Not resolved and not capped: callers do both."""
    out = set()
    if not body or ("webpack" not in body and "__webpack_require__" not in body):
        return out
    pubs = set(m.group(1) for m in RE_PUBLIC_PATH.finditer(body))
    pubs.add("/")
    maps = []
    for m in RE_MAP_LITERAL.finditer(body):
        pairs = {}
        for pm in RE_MAP_PAIR.finditer(m.group(1)):
            pairs[pm.group(1) or pm.group(2) or pm.group(3)] = pm.group(4) or pm.group(5)
        if 2 <= len(pairs) <= 600:
            maps.append(pairs)
    for pub in list(pubs)[:4]:
        for pairs in maps:
            hashes = sum(1 for v in pairs.values() if RE_HEX_HASH.match(v))
            for k, v in pairs.items():
                if hashes > len(pairs) * 0.6:
                    out.update(_hashed_chunk(pub, k, v))
                elif v.lower().endswith((".js", ".mjs")):
                    out.add(pub + v)
                else:
                    out.update((pub + v + ".js", pub + "js/" + v + ".js"))
        for names in maps:          # {1:"admin"} beside {1:"3f2a91bc"}: admin.3f2a91bc.js
            for hashed in maps:
                shared = set(names) & set(hashed)
                if names is hashed or len(shared) < 2:
                    continue
                for k in list(shared)[:200]:
                    if RE_HEX_HASH.match(hashed[k]) and not RE_HEX_HASH.match(names[k]):
                        out.update(_hashed_chunk(pub, names[k], hashed[k]))
    return out


def _hashed_chunk(pub, name, digest):
    return (pub + "%s.%s.js" % (name, digest),
            pub + "static/js/%s.%s.chunk.js" % (name, digest))


# Links an authenticated crawler must not request: GET is not always safe, and
# following /logout ends the very session the scan is using.
RE_UNSAFE_URL = re.compile(
    r'(?:^|[/_.?&=-])(?:log-?out|log_out|logoff|log-?off|sign-?out|sign_out|signoff|'
    r'end-?session|delete|destroy|remove|unsubscribe|deactivate|revoke|terminate|'
    r'disconnect|disable|uninstall|purge|wipe)(?:$|[/_.?&=#-])', re.I)
# No .json: Rails-style /users/sign_out.json and /item/5/delete.json are actions.
RE_STATIC_ASSET = re.compile(
    r'\.(?:m?js|cjs|css|map|webmanifest|txt|png|jpe?g|gif|svg|ico|webp|avif|'
    r'woff2?|ttf|eot|otf)$', re.I)


def is_unsafe_url(url):
    """True for a page or endpoint whose path or query reads like logout or a
    destructive action. Static files (remove-icon.svg, delete.js) never are."""
    try:
        rest = re.sub(r'^[a-z][a-z0-9+.-]*://[^/?#]*', '', _u(url) or "", flags=re.I)
    except Exception:
        return False
    if RE_STATIC_ASSET.search(re.split(r'[?#]', rest)[0]):
        return False
    return bool(RE_UNSAFE_URL.search(rest))


def describe_databases(store):
    """One line per vulnerability source for a report header: name, size and the
    date of the file it came from, so "0 vulnerable" says what it was checked against."""
    import os as _os
    names = {"retire": "retire.js", "osv": "OSV", "snyk": "Snyk"}
    out = []
    for label, db in getattr(store, "sources", []):
        count = len(db.data) if hasattr(db, "data") else getattr(db, "count", 0)
        line = u"%s (%d records" % (names.get(label, label), count)
        path = getattr(db, "path", None)
        try:
            if path and _os.path.exists(path):
                line += u", file dated %s" % time_fmt(_os.path.getmtime(path))
        except Exception:
            pass
        out.append(line + u")")
    return u"; ".join(out) or u"none loaded - severities are not shown"


def time_fmt(ts):
    import time as _time
    return _time.strftime("%Y-%m-%d", _time.localtime(ts))


def short_location(loc, full=False):
    f = str(loc.get("file", ""))
    ln, col = loc.get("line", 0) or 0, loc.get("col", 0) or 0
    pos = ":%d:%d" % (ln, col) if (ln > 1 or col > 1) else ""
    if full:
        return f + pos
    if " -> " in f:
        src = f.split(" -> ", 1)[1].split("://")[-1].lstrip("/.")
        parts = [p for p in src.split("/") if p and p != "."]
        return "map:" + "/".join(parts[-3:] if len(parts) > 3 else parts) + pos
    if "[browser runtime]" in f:
        return "browser runtime"
    if "[inline script" in f:
        base = f.split(" [inline")[0].split("?")[0].rstrip("/").split("/")[-1] or f
        return base + " (inline)" + pos
    return (f.split("?")[0].rstrip("/").split("/")[-1] or f) + pos


def render_table(rows, width=120, full_paths=False):
    """Fixed-width table, exactly one line per component, never wraps."""
    if not rows:
        return "\n[!] No components identified."
    c_mark, c_comp, c_ver, c_conf, c_hits, c_via = 2, 28, 15, 4, 4, 16
    c_loc = max(22, width - (c_mark + c_comp + c_ver + c_conf + c_hits + c_via + 7))
    fmt = "%-*s %-*s %-*s %-*s %*s %-*s %-*s"
    lines = ["", "=" * width,
             " COMPONENT INVENTORY - %d component/version pairs" % len(rows),
             "=" * width,
             fmt % (c_mark, "", c_comp, "COMPONENT", c_ver, "VERSION", c_conf, "CONF",
                    c_hits, "HITS", c_via, "DETECTED VIA", c_loc, "LOCATION"),
             "-" * width]
    for r in rows:
        lines.append(fmt % (
            c_mark, "!!" if r["vulns"] else "",
            c_comp, clean_cell(r["component"], c_comp),
            c_ver, clean_cell(r["version"] or "-", c_ver),
            c_conf, r["confidence"][:4],
            c_hits, len(r["locations"]),
            c_via, clean_cell(sorted(r["methods"])[0], c_via),
            c_loc, clean_cell(short_location(r["locations"][0], full_paths), c_loc)))
    lines.append("-" * width)

    vuln = [r for r in rows if r["vulns"]]
    if vuln:
        lines += ["", "=" * width,
                  " KNOWN-VULNERABLE VERSIONS - %d component(s)" % len(vuln),
                  "=" * width]
        for r in vuln:
            lines.append("")
            lines.append(" %s %s" % (r["component"], r["version"]))
            lines.append("   file : %s" % clean_cell(short_location(r["locations"][0], True), width - 12))
            for v in r["vulns"]:
                lines.append("   vuln : [%-6s] %-16s %s" % (
                    severity_label(v["severity"]), v["cve"] or "-",
                    clean_cell(v["summary"], max(20, width - 40))))
        lines.append("-" * width)
    return "\n".join(lines)


def render_markdown(rows, meta, max_locations=5, appendix=True, full_paths=False):
    """meta: ordered list of (label, value) pairs for the header block."""
    vuln = [r for r in rows if r["vulns"]]
    out = ["# Client-side component inventory", "", "| | |", "|---|---|"]
    for label, value in meta:
        out.append("| %s | %s |" % (label, md_text(value, 300)))
    out += ["| Components identified | %d |" % len(rows),
            "| Known-vulnerable | %d |" % len(vuln), "",
            "## 1. Component inventory", "",
            "| # | Component | Version | Confidence | Detected via | Hits | Location |",
            "|---:|---|---|---|---|---:|---|"]
    for i, r in enumerate(rows):
        out.append("| %d | %s%s | `%s` | %s | %s | %d | `%s` |" % (
            i + 1, md_text(r["component"], 48), " **!**" if r["vulns"] else "",
            clean_cell(r["version"] or "-", 24), md_text(r["confidence"], 12),
            md_text(", ".join(sorted(r["methods"])), 36), len(r["locations"]),
            clean_cell(short_location(r["locations"][0], full_paths), 70)))
    out += ["", "*Rows marked **!** have known vulnerabilities (section 2). Confidence: "
            "high = exact match (runtime read, package.json, hash or library version "
            "constant); medium = banner, brand marker or path; low = presence only. An "
            "empty version means the component was identified but ships no version "
            "string - normal for production builds.*", ""]
    if vuln:
        out += ["## 2. Components with known vulnerabilities", "",
                "| Component | Version | Severity | CVE | Summary | Fixed in | File |",
                "|---|---|---|---|---|---|---|"]
        for r in vuln:
            for v in r["vulns"]:
                out.append("| %s | `%s` | %s | %s | %s | %s | `%s` |" % (
                    md_text(r["component"], 40), clean_cell(r["version"], 24),
                    severity_label(v["severity"]), md_text(v["cve"] or v.get("id") or "-", 40),
                    md_text(v["summary"] or "-", 130), md_text(v["below"] or "-", 30),
                    clean_cell(short_location(r["locations"][0], True), 90)))
        out.append("")
    if appendix:
        out += ["## %d. Evidence" % (3 if vuln else 2), ""]
        for r in rows:
            out.append("### %s %s" % (md_text(r["component"], 80),
                                      md_text(r["version"], 40) or "(version unknown)"))
            out.append("")
            for loc in r["locations"][:max_locations]:
                out.append("- `%s`" % clean_cell(short_location(loc, True), 200))
                out.append("  - method: %s" % md_text(loc["method"], 40))
                if loc["evidence"]:
                    out.append("  - evidence: `%s`" % clean_cell(loc["evidence"], 160))
            extra = len(r["locations"]) - max_locations
            if extra > 0:
                out.append("- _... and %d more location(s); see the JSON or CSV output_" % extra)
            out.append("")
    return "\n".join(out)


def csv_rows(rows):
    """Header row plus one row per location. Caller writes them out."""
    yield ["component", "version", "confidence", "detected_via", "discovered_by",
           "hits", "file", "line", "col", "evidence", "cves", "severity",
           "max_severity", "fixed_in", "vuln_sources"]
    for r in rows:
        cves = "; ".join(v["cve"] for v in r["vulns"] if v["cve"])
        sev = "; ".join(severity_label(x) for x in
                        sorted(set(v["severity"] for v in r["vulns"] if v["severity"]),
                               key=severity_rank))
        top = severity_label(max_severity(r["vulns"])) if r["vulns"] else ""
        srcs = "; ".join(sorted(set(v.get("source", "") for v in r["vulns"] if v.get("source"))))
        fixed = "; ".join(sorted(set(v["below"] for v in r["vulns"] if v["below"])))
        for loc in r["locations"]:
            yield [r["component"], r["version"], r["confidence"], loc["method"],
                   ", ".join(sorted(r.get("origins") or ["static"])), len(r["locations"]),
                   short_location(loc, True), loc["line"], loc["col"],
                   csv_text(loc["evidence"], 300), cves, sev, top, fixed, srcs]


def rows_to_json(rows):
    out = []
    for r in rows:
        out.append({"component": r["component"], "version": r["version"],
                    "confidence": r["confidence"], "methods": sorted(r["methods"]),
                    "discovered_by": sorted(r.get("origins") or ["static"]),
                    "hit_count": len(r["locations"]), "locations": r["locations"],
                    "max_severity": severity_label(max_severity(r["vulns"])),
                    "vulnerabilities": r["vulns"]})
    return out


# Ways of finding a component that show its npm package name, not just a display name.
NPM_METHODS = ("package.json", "cdn-pkg@ver", "map:source-path", "map:node_modules", "url:node_modules")
RE_NPM_PURL = re.compile(r'^(?:@[a-z0-9~\-][a-z0-9._~\-]*/)?[a-z0-9~\-][a-z0-9._~\-]*\Z')
RE_PURL_VERSION = re.compile(r'^[0-9A-Za-z.+~_\-]*\Z')


def npm_purl(row):
    """Package URL, or "" when the npm name would be a guess: a tool that imports
    the SBOM looks advisories up by it, so a wrong one reports another package's CVEs."""
    comp, version = row["component"].strip(), row["version"]
    if not (comp.lower() in NPM_NAMES or comp.startswith("@") or set(row["methods"]) & set(NPM_METHODS)):
        return ""
    name = npm_name(comp).lower()
    if not RE_NPM_PURL.match(name) or not RE_PURL_VERSION.match(version):
        return ""
    return "pkg:npm/" + name.replace("@", "%40") + ("@" + version.replace("+", "%2B") if version else "")


def cyclonedx(rows, target):
    """The inventory as a CycloneDX 1.6 SBOM, with its known vulnerabilities."""
    components, vulns = [], []
    for r in rows:
        ref = r["component"] + "@" + r["version"]
        c = {"type": "file" if r["component"].startswith("asset:") else "library",
             "bom-ref": ref, "name": r["component"]}
        if r["version"]:
            c["version"] = r["version"]
        purl = npm_purl(r)
        if purl:
            c["purl"] = purl
        c["properties"] = [{"name": "jsinv:confidence", "value": r["confidence"]}]
        seen = []
        for loc in r["locations"]:
            o = {"location": loc["file"]}
            if loc["line"]:
                o["line"] = loc["line"]
            o["additionalContext"] = loc["method"]
            seen.append(o)
        c["evidence"] = {"occurrences": seen}
        components.append(c)
        for v in r["vulns"]:
            # one advisory can name several CVEs; an importer needs one id per entry
            for vid in [x.strip() for x in v["cve"].split(",") if x.strip()] or [v["id"]]:
                e = {"id": vid} if vid else {}
                if v["source"]:
                    e["source"] = {"name": v["source"]}
                e["ratings"] = [{"severity": v["severity"] or "unknown"}]
                if v["summary"]:
                    e["description"] = v["summary"]
                if v["below"]:
                    e["recommendation"] = "Upgrade to %s or later" % v["below"]
                if v["info"].startswith(("https://", "http://")):
                    e["advisories"] = [{"url": v["info"]}]
                e["affects"] = [{"ref": ref}]
                vulns.append(e)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:%s" % uuid.uuid4(), "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": {"components": [{"type": "application", "name": "jsinv", "version": __version__}]},
            "component": {"type": "application", "bom-ref": "target", "name": target}},
        "components": components,
        "dependencies": [{"ref": "target", "dependsOn": [c["bom-ref"] for c in components]}],
        "vulnerabilities": vulns}


# =========================================================================== selftest
# R5: every bug ever fixed in this tooling has a case here. Both the CLI
# (--selftest) and the Burp extension (Self-test button) run this exact list,
# which is also the parity proof between them.
#
# Each case: (label, text_or_url, mode, expected [(component, version), ...], forbidden)
#   mode "text" -> detect(), mode "html" -> detect_html_extras(), mode "url" -> detect_path()
#   version "" means "component found, version legitimately absent"
SELFTEST = [
    # regression (benchmark 2026-12-19): doc comments that name older versions or
    # browsers were reported as components
    ("highcharts doc comment", '/** @license Highcharts JS v7.0.0 (2018-12-11) */\n'
     ' * hooks in the {@link Highcharts.dateFormats} hook.\n *\n * Since v6.0.5, all dates', "text",
     [("Highcharts", "7.0.0")], [("Highcharts", "6.0.5"), ("Since", "6.0.5")]),
    ("highcharts minified", '{product:"Highcharts",version:"7.0.0",deg2rad:2*Math.PI/360}', "text",
     [("Highcharts", "7.0.0")], []),
    ("prose in comments", '// Safari 5.1.7 (at least) returns percentage\n'
     ' * As of version 1.2, Angular ships\n// Chrome 46.0.2464.0: x', "text",
     [], [("Safari", "5.1.7"), ("As of", "1.2"), ("Chrome", "46.0.2464")]),
    ("jquery banner", '/*! jQuery v3.4.1 | (c) JS Foundation */', "text",
     [("jQuery", "3.4.1")], []),
    ("jquery property", 'jQuery.fn.jquery="1.12.4";', "text",
     [("jQuery", "1.12.4")], []),
    # regression: banner-only library vanished when comments were stripped
    ("hammer banner", '/*! Hammer.JS - v2.0.8 - 2016-04-23 */', "text",
     [("Hammer.js", "2.0.8")], []),
    ("hammer minified", 'var Hammer=function(){var t;return q.VERSION="2.0.8",q}();', "text",
     [("Hammer.js", "2.0.8")], []),
    # regression: case-sensitive VERSION broke lowercase builds
    ("lodash lowercase", "lodash stuff; var version='4.17.15';", "text",
     [("Lodash", "4.17.15")], []),
    ("lodash minified", 'lodash stuff; q.VERSION="4.17.15";', "text",
     [("Lodash", "4.17.15")], []),
    # regression: moment.min.js renames the receiver, so no hooks./moment. prefix
    ("moment minified",
     'ce("x",function(e,t,n){n._d=new Date(D(e))}),c.version="2.24.0",e=bt,c.fn=mn,', "text",
     [("Moment.js", "2.24.0")], []),
    # regression: CKEDITOR.version was misread as Lodash
    ("no cross-library bleed", 'require("lodash");CKEDITOR.version="4.5.11";', "text",
     [("CKEditor", "4.5.11")], [("Lodash", "4.5.11")]),
    # regression: Lit dev build - version only in a runtime registry push
    ("lit dev registry", '(globalThis.litHtmlVersions??=[]).push("2.8.0");', "text",
     [("lit-html", "2.8.0")], []),
    ("lit transpiled registry",
     '((t=globalThis.litHtmlVersions)!==null&&t!==void 0?t:globalThis.litHtmlVersions=[]).push("2.7.5");',
     "text", [("lit-html", "2.7.5")], []),
    ("lit 1.x window registry",
     '(window.litHtmlVersions||(window.litHtmlVersions=[])).push("1.4.1");', "text",
     [("lit-html", "1.4.1")], []),
    ("lit-element registry", '(globalThis.litElementVersions??=[]).push("3.3.3");', "text",
     [("lit-element", "3.3.3")], []),
    ("reactive-element registry",
     '(globalThis.reactiveElementVersions??=[]).push("1.6.3");', "text",
     [("@lit/reactive-element", "1.6.3")], []),
    # regression: Lit PRODUCTION build - version tree-shaken out entirely (R2)
    ("lit production markers",
     'const h=(t,i)=>({_$litType$:1,strings:t});r._$litElement$=!0;'
     'const e=t.reactiveElementPolyfillSupport;', "text",
     [("lit-html", ""), ("lit-element", ""), ("@lit/reactive-element", "")], []),
    # regression: registry regex spanned statements and invented a component
    ("no statement bleed",
     'e.apiVersions&&e.apiVersions.push("v2");\nself.cacheVersions.push("20240101");', "text",
     [], [("api", "20240101"), ("cache", "20240101")]),
    # regression: reversed package.json key order was missed
    ("package.json forward", '{"name":"@corp/sdk","version":"1.4.2"}', "text",
     [("@corp/sdk", "1.4.2")], []),
    ("package.json reversed", '{"version":"1.4.2","name":"@corp/sdk"}', "text",
     [("@corp/sdk", "1.4.2")], []),
    # regression: bare-version banners (no "v") were missed
    # regression: the generator's first word was taken as the product name
    ("generator powered by",
     '<meta name="generator" content="Powered by Slider Revolution 5.4.8.1 - responsive slider">',
     "html", [("Slider Revolution", "5.4.8.1")], [("Powered", "5.4.8.1")]),
    ("generator plain", '<meta name="generator" content="WordPress 6.4.2">', "html",
     [("WordPress", "6.4.2")], []),
    ("generator suffix", '<meta name="generator" content="Elementor 3.18.3; features: e_font_icon_svg">',
     "html", [("Elementor", "3.18.3")], []),
    ("generator ver:", '<meta name="generator" content="WPML ver:4.6.8 stt:1;2,4">', "html",
     [("WPML", "4.6.8")], []),
    ("bare banner", "/*!\n * Slick 1.8.1\n */", "text",
     [("Slick Carousel", "1.8.1")], []),
    ("no date false positive", "/*! built 2016.04.23 by someone */", "text",
     [], [("built", "2016.04.23")]),
    ("no copyright false positive", "/*\n * Copyright 2019 1.2.3 Foundation\n */", "text",
     [], [("Copyright", "1.2.3")]),
    # regression: proximity signatures bled across lines into an unrelated version
    ("no cross-line bleed",
     '/*! jQuery v1.12.4 */\nHammer.VERSION="2.0.7";\nvar version=\'4.17.15\';//lodash', "text",
     [("jQuery", "1.12.4"), ("Hammer.js", "2.0.7")], [("Hammer.js", "4.17.15")]),
    ("global version", 'Polymer.version="3.4.1";', "text", [("Polymer", "3.4.1")], []),
    ("angular attr", '<body ng-version="15.2.9">', "text", [("Angular", "15.2.9")], []),
    ("moment", 'hooks.version="2.24.0";', "text", [("Moment.js", "2.24.0")], []),
    ("dompurify", 'DOMPurify.version="2.0.7";', "text", [("DOMPurify", "2.0.7")], []),
    # production builds with license comments stripped (excerpts of real cdnjs files
    # after terser); retire.js finds these with AST queries
    ("min: jQuery via variable", 'var b="3.4.1",w=function(e,t){return new w.fn.init(e,t)};w.fn=w.prototype={jquery:b,constructor:w}', "text", [("jQuery", "3.4.1")], []),
    ("min: jQuery UI", 't.ui=t.ui||{},t.extend(t.ui,{version:"1.11.4",keyCode:{BACKSPACE:8}})', "text", [("jQuery UI", "1.11.4")], []),
    ("min: Ember module", 'e("ember/version",["exports"],function(e){e.default="3.2.1"})', "text", [("Ember.js", "3.2.1")], []),
    ("min: Dojo", 'c.version={major:1,minor:8,patch:5,flag:"",revision:NaN}', "text", [("Dojo", "1.8.5")], []),
    ("min: Handlebars", 'e.HandlebarsEnvironment=s;var n=r(5),a=i(r(6));e.VERSION="4.0.13";e.COMPILER_REVISION=7', "text", [("Handlebars.js", "4.0.13")], []),
    ("min: DOMPurify", 'if(o.version="2.3.8",o.removed=[],!n||!n.document)return o', "text", [("DOMPurify", "2.3.8")], []),
    ("min: Axios via variable", 'var Ht="1.19.0",Wt=je.isFunction;dn.Axios=cn,dn.VERSION=Ht,dn.toFormData=Xe,dn.AxiosError=He', "text", [("Axios", "1.19.0")], []),
    ("min: Lodash via variable", 'var w,b="3.10.0",x=1;Nn.sample=Yr,Nn.VERSION=b,Pn("bind bindKey curry".split(" "),f)', "text", [("Lodash", "3.10.0")], []),
    ("min: ua-parser-js", 'return this},Gi.VERSION="2.0.9",Gi.BROWSER=_i([h,g,k,m])', "text", [("ua-parser-js", "2.0.9")], []),
    ("min: highlight.js", 'e.debugMode=()=>{o=!1},e.safeMode=()=>{o=!0},e.versionString="10.4.0";', "text", [("highlight.js", "10.4.0")], []),
    ("min: zrender", 't.showDebugDirtyRect=function(t,e){return e},t.util=$,t.version="5.2.0"', "text", [("zrender", "5.2.0")], []),
    ("min: CKEditor 5 via variable", 'const i="34.0.0",r=i,n=window;if(n.CKEDITOR_VERSION)throw 1;n.CKEDITOR_VERSION=i', "text", [("CKEditor 5", "34.0.0")], []),
    ("min: variable takes the nearest earlier value", 'var b="1.0.0";function f(){var b="3.5.0",w=1;w.fn=w.prototype={jquery:b}}', "text", [("jQuery", "3.5.0")], [("jQuery", "1.0.0")]),
    ("handlebars", 'Handlebars.VERSION="4.0.11";', "text", [("Handlebars.js", "4.0.11")], []),
    ("bootstrap banner", '/*! Bootstrap v4.3.1 (https://getbootstrap.com/) */', "text",
     [("Bootstrap", "4.3.1")], []),
    # url-mode cases
    ("cdnjs path", "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js", "url",
     [("jQuery", "3.4.1")], []),
    # regression: greedy version class swallowed ".min"
    ("filename version", "https://t.tld/vendor/hammer-2.0.8.min.js", "url",
     [("Hammer.js", "2.0.8")], []),
    ("unpkg pkg@ver", "https://unpkg.com/lit-html@2.8.0/lit-html.js", "url",
     [("lit-html", "2.8.0")], []),
    ("unbundled node_modules", "https://t.tld/node_modules/lit-html/lit-html.js", "url",
     [("lit-html", "")], []),
    ("query ver", "https://t.tld/assets/app.css?ver=2.3.1", "url",
     [("asset:app.css", "2.3.1")], []),
    # regression: only the FIRST match per signature was reported, so a vendor
    # bundle carrying two copies of a library hid the vulnerable one entirely.
    ("two versions, one file",
     'jQuery.fn.jquery="3.7.1";' + ("x;" * 200) + 'jQuery.fn.jquery="1.12.4";', "text",
     [("jQuery", "3.7.1"), ("jQuery", "1.12.4")], []),
    ("two banners, one file",
     '/*! jQuery v1.7.2 */\nvar a=1;\n/*! jQuery v3.7.1 */', "text",
     [("jQuery", "1.7.2"), ("jQuery", "3.7.1")], []),
    # detection audit 2026-12-24. The "min" cases are cut from the real releases, minified with
    # their comments removed.
    ("angular 1.x is AngularJS", "https://cdn.jsdelivr.net/npm/angular@1.7.9/angular.min.js", "url",
     [("AngularJS", "1.7.9")], [("Angular", "1.7.9")]),
    ("angular 1.x package.json", '{"name":"angular","version":"1.8.3"}', "text",
     [("AngularJS", "1.8.3")], [("Angular", "1.8.3")]),
    ("version directory", "https://t.tld/bootstrap/4.3.1/js/bootstrap.min.js", "url",
     [("Bootstrap", "4.3.1")], []),
    ("plugin banner is not the library",
     '/*!\n * Datepicker for Bootstrap v1.10.0 (https://github.com/uxsolutions/bootstrap-datepicker)\n */', "text",
     [], [("Bootstrap", "1.10.0")]),
    ("requires DataTables", '/*! Responsive 2.2.3\n * requires DataTables 1.10.3 or newer */', "text",
     [], [("DataTables", "1.10.3")]),
    ("oasVersion is not DataTables", 'const n={oasVersion:"3.1.0"};x.oasVersion="3.0.3"', "text",
     [], [("DataTables", "3.1.0"), ("DataTables", "3.0.3")]),
    ("HugeRTE is not TinyMCE", 'majorVersion:"1",minorVersion:"0.4",releaseDate:"2024"', "text",
     [("HugeRTE", "1.0.4")], [("TinyMCE", "1.0.4")]),
    ("TinyMCE", 'majorVersion:"4",minorVersion:"9.11",releaseDate:"2020-07-13"', "text",
     [("TinyMCE", "4.9.11")], [("HugeRTE", "4.9.11")]),
    ("Firebase is not Sentry", 'var SDK_VERSION="8.10.1";firebase.SDK_VERSION=SDK_VERSION', "text",
     [], [("Sentry Browser SDK", "8.10.1"), ("Sentry", "8.10.1")]),
    ("React prose", '// In React v16.11 and below, refs were strings\n// see React v17.0+', "text",
     [], [("React", "16.11"), ("React", "17.0")]),
    ("React banner names the file", '/**\n * @license React v16.13.1\n * react-is.production.min.js\n */', "text",
     [("react-is", "16.13.1")], [("React", "16.13.1")]),
    ("min: Bootstrap 3 part", 'var l=\'[data-dismiss="alert"]\',p=function(n){t(n).on("click",l,this.close)};'
     'p.VERSION="3.4.1",p.TRANSITION_DURATION=150,p.prototype.close=function(n){}', "text",
     [("Bootstrap", "3.4.1")], []),
    ("min: Bootstrap 4", 'var Y="alert",ve="bs.alert",Le="."+ve;s(l,null,[{key:"VERSION",get:function(){return"4.3.0"}}]),s})();'
     't(document).on(je.CLICK_DATA_API,\'[data-dismiss="alert"]\',f)', "text", [("Bootstrap", "4.3.0")], []),
    ("min: Bootstrap 5", 'static get VERSION(){return"5.0.2"}static get NAME(){throw new Error(\'You have to implement '
     'the static method "NAME", for each component!\')}static get DATA_KEY(){return"bs."+this.NAME}', "text",
     [("Bootstrap", "5.0.2")], []),
    ("min: Vue 2", 'Object.defineProperty(V,"FunctionalRenderContext",{value:sn}),V.version="2.5.17";', "text",
     [("Vue.js", "2.5.17")], []),
    ("min: Vue 3 via variable", 'const ca=Symbol(""),Hi="3.0.5",zi="x";T.vShow=Ca,T.version=Hi,T.warn=function(n){}', "text",
     [("Vue.js", "3.0.5")], []),
    ("min: React", 'o.useTransition=function(){return p.current.useTransition()},o.version="18.3.1"})})();', "text",
     [("React", "18.3.1")], []),
    ("min: React DOM", 'version:"18.3.1",rendererPackageName:"react-dom"};(function(', "text",
     [("React DOM", "18.3.1")], [("React", "18.3.1")]),
    ("React DOM 18 internal suffix", '{"name":"react-dom","version":"18.3.1-next-f1338f8080-20240426"}', "text",
     [("React DOM", "18.3.1")], []),
    ("min: three.js revision", 'detail:{revision:"124"}})),g.ACESFilmicToneMapping=4,g.AddEquation=100', "text",
     [("three.js", "0.124.0")], [("three.js", "124")]),
    ("min: Knockout", 'e.version="3.4.2",e.b("version",e.version),e.options={deferUpdates:!1}', "text",
     [("Knockout", "3.4.2")], []),
    ("min: core-js", 'n.push({version:"3.38.1",mode:r?"pure":"global",copyright:"x"})', "text",
     [("core-js", "3.38.1")], []),
    ("min: AngularJS", '.info({angularVersion:"1.6.9"})}function dn(t,e){}', "text",
     [("AngularJS", "1.6.9")], []),
    ("scoped package pair", 'const n="@azure/msal-browser",i="3.27.0";', "text",
     [("@azure/msal-browser", "3.27.0")], []),
    ("module federation share", 'register("react","18.2.0",(()=>()=>r(1)))', "text", [("React", "18.2.0")], []),
    ("a value read from an object is not its name", 'var o="9.9.9";w.fn=w.prototype={jquery:o.version}', "text",
     [], [("jQuery", "9.9.9")]),
]

# Redirect extraction cases: (label, body, expected targets).
# An empty expected list means "must find nothing" - a false-positive guard.
REDIRECT_SELFTEST = [
    ("meta refresh",
     '<meta http-equiv="refresh" content="0; url=/portal/home">', ["/portal/home"]),
    ("meta refresh no quotes",
     '<meta http-equiv=refresh content=0;url=/app/dashboard>', ["/app/dashboard"]),
    ("meta refresh reversed",
     '<meta content="3; url=https://sso.idp.tld/login" http-equiv="refresh">',
     ["https://sso.idp.tld/login"]),
    ("js location assign",
     'window.location = "/auth/callback?code=1";', ["/auth/callback?code=1"]),
    ("js location.href",
     'if(!t){document.location.href="https://app.tld/v2/start";}',
     ["https://app.tld/v2/start"]),
    ("js location.replace",
     'location.replace("/session/expired");', ["/session/expired"]),
    ("js top.location",
     'top.location="/sso/begin";', ["/sso/begin"]),
    ("no redirect in plain js",
     'var x={a:1};console.log(x);', []),
]


# Severity normalisation and version-range matching across databases.
SEVERITY_SELFTEST = [
    ("retire low/med/high", "high", "High"),
    ("GHSA MODERATE", "MODERATE", "Medium"),
    ("GHSA CRITICAL", "CRITICAL", "Critical"),
    ("snyk critical", "critical", "Critical"),
    ("cvss 9.1 numeric", "9.1", "Critical"),
    ("cvss 7.5 numeric", "7.5", "High"),
    ("cvss 5.3 numeric", "5.3", "Medium"),
    ("cvss 3.1 numeric", "3.1", "Low"),
    ("unknown stays blank", "", "-"),
    # regression: records carrying only a CVSS vector scored as unknown, so a 9.8
    # Critical printed "-" and sorted below Info. Expected values are the
    # published base scores for these vectors.
    ("cvss vector 9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Critical"),
    ("cvss vector 7.4", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", "High"),
    ("cvss vector 6.1 scope", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Medium"),
    ("cvss vector 3.3", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", "Low"),
    ("cvss garbage ignored", "AV:X/AC:ZZ", "-"),
]

# OSV range semantics: introduced/fixed events, and last_affected.
OSV_SELFTEST = [
    ("osv fixed range vulnerable", "4.17.15", True),
    ("osv fixed range patched", "4.17.19", False),
    ("osv fixed range above", "4.17.21", False),
]


def _osv_fixture():
    db = OsvDB()
    db.add_record({
        "id": "GHSA-p6mc-m468-83gg", "aliases": ["CVE-2020-8203"],
        "summary": "Prototype pollution in lodash",
        "database_specific": {"severity": "HIGH"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"}],
        "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [
                          {"introduced": "0"}, {"fixed": "4.17.19"}]}]}]})
    return db


def _snyk_fixture():
    db = SnykDB()
    db.ingest({"vulnerabilities": [
        {"packageName": "jquery", "severity": "medium", "id": "SNYK-JS-JQUERY-174006",
         "title": "Cross-site Scripting (XSS)", "fixedIn": ["3.5.0"],
         "identifiers": {"CVE": ["CVE-2020-11022"]},
         "semver": {"vulnerable": [">=1.2.0 <3.5.0"]}, "cvssScore": 6.1}]})
    return db


def run_selftest():
    """Returns (passed, failed, lines) - lines are human-readable results."""
    passed = failed = 0
    lines = []
    for label, text, mode, expected, forbidden in SELFTEST:
        found = (detect(text, "selftest", do_presence=False) if mode == "text"
                 else detect_html_extras(text, "selftest") if mode == "html"
                 else detect_path(text))
        got = set()
        for f in found:
            got.add((f["component"], f["version"]))
        problems = []
        for exp in expected:
            if exp not in got:
                problems.append("missing %s %s" % (exp[0], exp[1] or "(no version)"))
        for bad in forbidden:
            if bad in got:
                problems.append("false positive %s %s" % bad)
        if problems:
            failed += 1
            lines.append("FAIL  %-26s %s" % (label, "; ".join(problems)))
            lines.append("      got: %s" % (sorted(got) or "nothing"))
        else:
            passed += 1
            lines.append("ok    %-26s %s" % (label, sorted(expected) or "(no match expected)"))

    # redirect extraction has its own shape of assertion
    for label, body, expected in REDIRECT_SELFTEST:
        got = extract_redirects(body)
        missing = [e for e in expected if e not in got]
        unexpected = [g for g in got if expected and g not in expected]
        if missing or (not expected and got):
            failed += 1
            lines.append("FAIL  %-26s missing=%s got=%s" % (label, missing, sorted(got)))
        else:
            passed += 1
            lines.append("ok    %-26s %s" % (label, sorted(got) or "(none expected)"))

    for label, raw, expected in SEVERITY_SELFTEST:
        got = severity_label(raw)
        if got != expected:
            failed += 1
            lines.append("FAIL  %-26s expected %s got %s" % (label, expected, got))
        else:
            passed += 1
            lines.append("ok    %-26s %s" % (label, got))

    osv = _osv_fixture()
    for label, version, should_hit in OSV_SELFTEST:
        hits = osv.vulns_for("Lodash", version)
        if bool(hits) != should_hit:
            failed += 1
            lines.append("FAIL  %-26s expected hit=%s got %d" % (label, should_hit, len(hits)))
        elif hits and (hits[0]["severity"] != "high" or "CVE-2020-8203" not in hits[0]["cve"]):
            failed += 1
            lines.append("FAIL  %-26s wrong record: %s" % (label, hits[0]))
        else:
            passed += 1
            lines.append("ok    %-26s %s" % (label, (hits[0]["cve"] + " " +
                                                     hits[0]["severity_label"]) if hits else "not vulnerable"))

    # An OSV record with no database_specific.severity, only a CVSS vector. This
    # is the shape that used to report "-" for a 9.8 Critical.
    vec_db = OsvDB()
    vec_db.add_record({
        "id": "GHSA-vector-only", "aliases": ["CVE-2024-0001"],
        "summary": "Vector-only advisory",
        "severity": [{"type": "CVSS_V3",
                      "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                      "ranges": [{"type": "SEMVER", "events": [
                          {"introduced": "0"}, {"fixed": "5.0.0"}]}]}]})
    vec_hits = vec_db.vulns_for("Lodash", "4.17.15")
    if len(vec_hits) == 1 and vec_hits[0]["severity"] == "critical":
        passed += 1
        lines.append("ok    %-26s %s from vector" % ("osv vector-only severity",
                                                     vec_hits[0]["severity_label"]))
    else:
        failed += 1
        lines.append("FAIL  %-26s got %s" % ("osv vector-only severity", vec_hits))

    snyk = _snyk_fixture()
    for label, version, should_hit in (("snyk semver vulnerable", "1.12.4", True),
                                       ("snyk semver patched", "3.5.1", False)):
        hits = snyk.vulns_for("jQuery", version)
        if bool(hits) != should_hit:
            failed += 1
            lines.append("FAIL  %-26s expected hit=%s got %d" % (label, should_hit, len(hits)))
        else:
            passed += 1
            lines.append("ok    %-26s %s" % (label, (hits[0]["severity_label"] + " " +
                                                     hits[0]["cve"]) if hits else "not vulnerable"))

    store = VulnStore().add("osv", osv).add("snyk", snyk)
    merged = store.vulns_for("Lodash", "4.17.15")
    if len(merged) == 1 and merged[0]["severity"] == "high":
        passed += 1
        lines.append("ok    %-26s merged from %s" % ("multi-source merge", merged[0]["source"]))
    else:
        failed += 1
        lines.append("FAIL  %-26s got %s" % ("multi-source merge", merged))

    lines.append("")
    lines.append("%d passed, %d failed, %d signatures, %d markers loaded"
                 % (passed, failed, len(SIG_COMPILED), len(MARKER_COMPILED)))
    return passed, failed, lines


if __name__ == "__main__":
    import sys
    ok, bad, report = run_selftest()
    print("\n".join(report))
    sys.exit(1 if bad else 0)
