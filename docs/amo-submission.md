# Submitting jsinv to addons.mozilla.org

Upload `jsinv-firefox-<version>.xpi` (the `extension/firefox` folder, zipped).
AMO will ask for source code because `rules.js` is generated: upload
`jsinv-firefox-source-<version>.zip` and paste the build steps below into the
"Notes to Reviewer" field together with the notes.

Platform: **Firefox for desktop only.** Do not tick Android.

## Build steps (for the reviewer)

Requirements: Python 3.8 or newer, no packages, any OS. Run from the unpacked source folder.

```
python3 gen_js_rules.py      # writes jsinv-ext/rules.js from jsinv_core.py
python3 build_ext.py         # writes extension/firefox (and the other builds)
```

`extension/firefox/` is then byte-for-byte the uploaded add-on. Everything else in
it is copied unchanged from `jsinv-ext/`: nothing is minified, bundled or
transpiled. The only generated file is `rules.js`: the detection regexes and
self-test cases from `jsinv_core.py` (the Python CLI's engine), serialised as JS
data so the browser and the CLI detect exactly the same things.

## Notes to reviewer (paste)

jsinv is a tool for authorised web security testing. It inventories the
JavaScript libraries a page uses (name, version, file, line) and matches them
against public vulnerability databases, like retire.js.

Network activity, all of it:
1. Vulnerability databases, downloaded as data from their publishers:
   retire.js `jsrepository-v2.json` (raw.githubusercontent.com) and OSV's npm
   `all.zip` (osv-vulnerabilities.storage.googleapis.com). Requests carry no
   cookies and no user data. The user can turn the automatic download off.
2. The site being inspected: the extension re-fetches the scripts and sourcemaps
   that page loaded, to read their contents. By default only from the page's own
   origin; Settings can allow extra hosts.
3. Optional, off by default: Burp Suite sync. After the user pastes a pairing code
   from their own Burp Suite (default 127.0.0.1), the extension GETs findings
   from it once a minute. The request carries only the pairing token; nothing
   from the browser is sent to Burp.

No data leaves the browser, so the manifest declares
`data_collection_permissions: { required: ["none"] }`. There is no analytics or
telemetry, and no remote code. The databases are data: version ranges and the
detection regexes retire.js publishes. retire.js's in-page "func" entries are read
as property paths (for example `jQuery.fn.jquery`) and never evaluated; see
`readExpr` in `collector.js`. There is no `eval`, no `new Function` and no
`innerHTML`.

Permissions:
- `<all_urls>` host access, plus content scripts: libraries are inventoried on
  whichever site the tester is assessing. `collector.js` (MAIN world) reads
  version properties such as `window.jQuery.fn.jquery`; `bridge.js` passes them
  to the background.
- `webRequest`: lists the scripts a page loads and the redirects it follows
  (observe only: `onCompleted`, `onBeforeRedirect`, `onHeadersReceived`; no blocking).
- `webNavigation`: resets a tab's inventory when it navigates.
- `tabs`: the panel shows the current tab's URL and finds its inventory.
- `storage`, `unlimitedStorage`: the OSV database is tens of MB.
- `downloads`: CSV, Markdown, JSON and SBOM export.
- `alarms`: the optional Burp sync, once a minute.

Content security policy: the manifest sets `extension_pages` to
`script-src 'self'; object-src 'self'`. That is Firefox's MV3 default without
`upgrade-insecure-requests`: with it, Firefox rewrites the background's `http://`
requests to `https://`, and the add-on cannot read the scripts of the plain-HTTP
sites it is used to test (often internal applications). Scripts are still limited
to the add-on's own files.

Known linter warning: `KEY_FIREFOX_ANDROID_UNSUPPORTED_BY_MIN_VERSION`. The add-on
is desktop-only (no `gecko_android`), and `strict_min_version` is 140, where
desktop supports `data_collection_permissions`.

How to test: open any site that loads jQuery, open the jsinv panel. The first
start downloads the databases (Settings shows progress); the panel then lists
the libraries with their CVEs. Settings > Run self-test runs the detection checks.

## Listing text

**Summary** (manifest description, 203 characters):
Inventories client-side JavaScript libraries with versions, file paths and CVE
severity, for security testing. Reads versions from the live page and scans every
script, sourcemap and lazy chunk it loads.

**Description:**
jsinv lists the JavaScript libraries a website uses, with their versions and
known vulnerabilities, for penetration testers and security reviewers.

- Finds libraries in minified production bundles, webpack chunks and sourcemaps,
  not only in license banners, and reads versions from the live page.
- Matches them against retire.js and OSV (GitHub advisories), with severity,
  CVE, fixed version and the exact file and line as evidence.
- Exports CSV and Markdown for reports, and a CycloneDX SBOM.
- In-scope only: scans only the hosts in your engagement scope.
- Optional Burp Suite sync, with the jsinv Burp extension.

What it sends: it downloads the retire.js and OSV databases from their
publishers, and re-requests the scripts of the page you are inspecting. Nothing
about you or your browsing is sent anywhere. No analytics.

Use it only on sites you are authorised to test.

**Category:** Privacy & Security. **License:** MIT.
**Homepage / support:** https://github.com/Vraj-Bharambe/jsinv
