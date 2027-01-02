# Changelog

Notable changes per release, newest first.

## [Unreleased]

## [3.2.0]

### Burp Suite
- **The Python (Jython) build is back**, as `jsinv_burp.py` next to `jsinv_core.py`, for
  those who prefer it to `jsinv-montoya.jar`. It was removed in 3.0.5 and has the fixes
  made since: page text is never drawn as HTML, only Proxy and Repeater traffic is
  queued, a full queue no longer holds up the proxy, unquoted `src` and `href` are
  followed, manifest keys are not requested, and there is an SBOM export.
- **Python build: Burp's cookie jar is used** when no request to a host was captured. The
  lookup called a method Burp does not have, so those scans ran without cookies.

### Command line
- **Crawl scope works for IPv6 targets.** A target on `[2001:db8::5]` put every other
  `[2001:...]` address in scope. `--allow-domain` now sees the address without brackets.
- **Without the optional `requests` package, compressed files are read** and the pages of a
  redirect chain are scanned. Before, a gzipped bundle looked empty. `--proxy` was ignored
  there and now works, and a 404 no longer counts as a request with no response.

### Browser extension
- **Source maps of scripts that only a manifest lists are read.** A scan therefore sends
  up to one more request per such script. *Fetch sourcemaps* in Settings turns it off.
- **A malformed `sourceMappingURL` no longer stops the scan** of that file and of the
  files queued after it; it is listed in the panel's errors.

### Console collector
- **It finds everything the extension's collector does.** jQuery Migrate, DataTables,
  Select2, jPlayer, pendo, Video.js, PDF.js and older TinyMCE were missing. A test now
  compares the two lists.
- **The page's API calls are no longer listed**, so `--browser-json` cannot repeat a POST
  as a GET. Collect again rather than reusing an old `collected.json`.

### All engines
- **Known-file hashes match files with Windows line ends** in the browser and Java engines,
  as in the CLI. The evidence now shows the hash everywhere.

### Internal
- Link discovery lives once in `jsinv_core.py`, for the CLI and the Python Burp build; the
  extension's pages share `common.js`. `tests/run_all.py` runs every test file, for
  `check.sh`, `check.ps1` and CI alike.

## [3.1.0]

### All engines: reports
- **SBOM export.** CycloneDX 1.6 JSON with every component, where it was seen, and its
  known vulnerabilities: `--sbom FILE` in the CLI, **Export › SBOM** in the browser and
  Burp. A component gets an npm package URL only when its npm name is known.

### All engines: names and versions
- **More libraries are found inside minified code and bundles**, with their version:
  Bootstrap 3 to 5, Vue 2 and 3, React and React DOM, AngularJS, Knockout, Leaflet,
  Chart.js, core-js, Underscore, Backbone, Marionette, Alpine.js, htmx, GSAP, Quill,
  ECharts, Sentry, npm packages that carry their own name, and others. 187 patterns.
- **Wrong names fixed.** AngularJS 1.x named from a URL, file name or package data was
  "Angular". "Datepicker for Bootstrap v1.10.0" was Bootstrap 1.10.0, and "requires
  DataTables 1.10.3" was DataTables. `oasVersion` was DataTables, HugeRTE was TinyMCE,
  Firebase was Sentry, and Hammer.js was sometimes Knockout.
- **Wrong versions fixed.** three.js revision 124 is 0.124.0, React DOM's internal
  `18.3.1-next-…` is 18.3.1, build metadata (`1.8.3+sha.5`) no longer changes the order,
  and prose such as "React v16.11 and below" is not a version.
- **A version in a directory is read** (`/bootstrap/4.3.1/js/bootstrap.min.js`).
- **A file that took 14 seconds to scan** (`html2canvas.min.js`) no longer does.

### All engines: vulnerability matching
- **Malware records and withdrawn advisories are ignored.** A page variable named `esri`
  was reported as "Malicious code in esri (npm)", and 449 withdrawn npm advisories were
  still flagged. Extension users: press **Update now** once, because data saved by an older
  version does not say which advisories were withdrawn.
- **"Fixed in" is the fix for the version found**, not another branch's, and an advisory
  with two vulnerable spans no longer covers the safe versions between them.
- **retire.js data:** every copy in a file is reported, not only the first; Windows line
  ends match; a hash in a file name is not a version; `excludes` and `npmname` are used.
- **jQuery UI Dialog, Tooltip and Autocomplete get their OSV advisories.** Their display
  names did not map to the `jquery-ui` package.

### Browser extension and console script
- **Underscore is no longer reported as Lodash.** Both libraries live at `window._`, and the
  runtime read called either one Lodash, so Underscore 1.13.6 showed as "Lodash 1.13.6" and
  was checked against Lodash's advisories. The evidence now names the real read,
  `window._.VERSION`.
- **One library is one row.** `Swal`, `swal` and `Sweetalert2` are one object, a page's own
  `var VERSION` is not a component, CKEditor 5 is not also CKEditor 4, and Preact's React
  stand-in is reported as Preact.
- **New reads from the live page:** Vue inside a bundle, single Bootstrap 3 and 4 plugins,
  core-js, Next.js, jQuery Mobile, jsPDF and Materialize; Chart.js 2, Popper, jQuery
  Validate and Slick without a version.

### CLI and Burp Suite
- **Script and link tags without quotes are followed** (`<script src=/app.js>`), which is
  what HTML minifiers write. The crawler skipped those files.

### Browser extension
- **Firefox scans moved files again.** With "same origin only" on, a file from a manifest
  or service worker that redirected to another path on the same site was skipped in
  Firefox, so its libraries were missing. New in 3.0.5; Chromium was not affected.

## [3.0.5]

### All engines
- **A pre-release now sorts before its release.** `3.0.0-rc1` counted as newer than
  `3.0.0`, so an advisory fixed in 3.0.0 missed a site on the release candidate.
- **The full `lodash.js` is identified without a database.** Its version variable sits
  530 KB before `lodash.VERSION = VERSION`, past the 400 KB the engine looked back.
- **Minified Moment (`moment.min.js`) is identified without a database**, 2.10 to 2.30.
- **Reports leave "Fixed in" empty when there is no fix.** retire.js and OSV write
  `999.999.999` or `2.999.999` for that, and reports showed it as a version.
- **No more versions read from doc comments.** "Since v6.0.5" inside the Highcharts 7.0.0
  source was reported as Highcharts 6.0.5, and lines like "Safari 5.1.7" or "As of
  version 1.2" became components. Minified Highcharts is now found from its
  `product:"Highcharts",version:"…"` object.
- **Asset manifests: only the values are fetched.** Keys such as `"742.chunk.js"` were
  requested as paths, adding 404s to the target's logs.

### Burp Suite
- **The table draws page text as plain text.** A component name starting with `<html>`
  (from a page's generator tag) was rendered as HTML, and Swing fetched any image in it
  from the tester's machine, outside Burp.
- **A response dropped from the full queue can be analysed again**; it used to stay
  marked as seen, so a later import skipped it as "already analysed".
- **Only Proxy and Repeater traffic is queued.** Scanner and Intruder responses crowded
  real files out of the queue; the scanner's still reach the passive scan check.
- **A failed OSV download falls back to the bundled snapshot** instead of leaving no
  OSV data when there is no earlier copy on disk.
- **The Jython build (`jsinv_burp.py`) is gone.** Use `jsinv-montoya.jar`.

### Browser extension
- **The CSV export has the same columns, in the same order, as the CLI and Burp.**
- **Settings keeps the database status current** while a download runs; it used to
  stay on "Starting…" until the page was reopened.
- **The extension's own requests follow redirects one hop at a time** while "same origin
  only" is on, checking each hop: a 3xx from an in-scope URL could take the session to
  another host. Same-origin hops are still followed and scanned.
- **Requests the page sent with POST (or any non-GET) are not fetched again as a GET**,
  and fetch/XHR entries from the page's resource list are no longer re-requested.

## [3.0.4]

### Burp Suite
- **Professional only.** In Community Edition the extension now loads nothing and says
  so in its output and in Burp's event log; Burp Suite DAST is not supported.
- **The active scan seeds from history the same way**, inside Burp's filters, instead
  of copying the whole proxy history first.
- **The bundled OSV snapshot holds every npm security advisory** (about 8,000), not only
  those for libraries the engine names. Malicious-package reports, which name no library
  a site serves, are left out; that is what makes the full set fit in the jar.
- **Imports read Proxy history and the Site map one item at a time**, inside Burp's
  filter, so no list of messages is built at all.

## [3.0.3]

### Burp Suite (changes from PortSwigger's BApp review)
- **Issues go through Burp's scanner.** Vulnerable libraries are now reported by a
  passive scan check, so Burp schedules, de-duplicates and lists them (Dashboard and
  Target › Issues) like its own findings. The extension no longer writes issues to
  the site map by itself; **Export › Send to Burp Issues** still does, on request.
- **Edition aware.** In Community Edition the issue toggle and the active scan are
  greyed out (Community has no scanner issues; crawling is a Professional feature).
  The inventory, imports, exports and browser sync work as before.
- **Offline OSV.** The jar carries an OSV snapshot cut to the libraries the engine
  can name, next to the bundled retire.js database.
- **The retire.js download verifies the server's certificate** even when Burp is set
  not to.
- **Large projects:** imports, the host list and Diagnostics no longer copy the whole
  proxy history or site map; Burp's filters keep only what can be analysed. An import
  no longer hangs after unload, and unload interrupts it.
- **The Evidence pane is Burp's own text editor**, with its theme, font size and search.
- **Typing in the filter box stays fast** with large inventories.
- A failure while auto-loading databases is now logged instead of silently lost.

## [3.0.2]

### All front-ends
- **OSV now finds advisories for libraries retire.js names differently from npm.**
  Next.js, three.js, highlight.js, DataTables, the jQuery UI widgets, Froala and
  mustache.js were looked up under their retire.js names (`nextjs`, `threejs`...),
  which OSV doesn't use, so OSV returned nothing for them. Next.js alone has 188
  advisories in OSV.

## [3.0.1]

The first stable 3.0 release. It is numbered 3.0.1 rather than 3.0.0 because the
browser stores already carry 3.0.0.5 (beta 5), and a store refuses a lower version.

### Burp Suite
- **Burp lists the extension as "Vulnerable JS Library Scanner"**, a name that says
  what it does, ahead of the BApp Store submission. Before, the Java build showed
  "jsinv" and the Jython build "JS Component Inventory". The tab is still
  "JS Components".
- **Works offline out of the box.** The jar carries the retire.js database as it was
  at build time (Apache-2.0, licence included), and uses it until a newer copy is
  downloaded or loaded. Before, a machine with no internet had no CVEs until files
  were copied over by hand. The build fetches it and never commits it; an offline
  build still succeeds, with a warning, and no bundled copy.
- **Unloading stops database downloads.** The OSV download (about 220 MB) used to run
  on after the extension was unloaded.
- **Unexpected errors go to Burp's error log with their stack trace**
  (Extensions › Installed › Errors), as well as the Log tab.
- **Gradle wrapper**: `cd burp && ./gradlew jar` builds without installing Gradle.

## [3.0.0-beta.5]

### Chrome Web Store
- **Description shortened to 126 characters.** The Chrome Web Store refuses a
  manifest description over 132; the build now checks it.
- **`minimum_chrome_version` 111**, where content scripts can run in the page's own
  world (the in-page version reads need it); the build checks it.
- **Store icon padded** to Google's guideline: 96 px artwork inside 128 px.
- `PRIVACY.md`: the privacy policy both stores link to. The Chrome Web Store counts
  reading website content as handling user data even when it never leaves the
  device, so the listing declares it.
- `docs/chrome-web-store.md`: listing text, single purpose, a justification for each
  permission, the privacy-form answers and reviewer test steps.

## [3.0.0-beta.4]

### Fixed
- **Firefox with "Never remember history": databases could not be saved.** In
  permanent private browsing Firefox refuses the add-on's IndexedDB writes ("A
  mutation operation was attempted on a database that did not allow mutations"), so
  Update now and Load failed and nothing was ever loaded. The databases now fall back
  to the add-on's own storage there, which persists. Tested in Firefox 162 in both
  modes: OSV's 237,509 records load and survive an add-on reload.

## [3.0.0-beta.3]

### Fixed
- **Firefox: plain-HTTP sites were never scanned statically.** Firefox's default
  Manifest V3 policy for extension pages includes `upgrade-insecure-requests`, so the
  background's `http://` requests were silently rewritten to `https://` and failed
  (localhost excepted). On any HTTP target, typically an internal application, the
  panel showed "0 files analysed" and only what the live page exposed. The Firefox
  manifest now sets its own policy, `script-src 'self'; object-src 'self'`, and the
  build refuses a Firefox manifest whose policy upgrades requests. Found by running
  the submission build in Firefox 162 against a named HTTP host.
- **retire.js's jQuery UI widget entries have readable names**: "jQuery UI Dialog",
  "jQuery UI Tooltip", "jQuery UI Autocomplete" instead of `jquery-ui-dialog`. They
  stay separate rows because their advisories differ from jQuery UI's.
- Settings: bold words inside an option's description no longer break onto a line
  of their own.

## [3.0.0-beta.2]

### Fixed
- **Minified production code: jsinv now finds everything retire.js finds, and more.**
  Builds strip license banners, and the version then sits in code such as
  `var b="3.4.1";w.fn=w.prototype={jquery:b}`. Measured on 200 vulnerable files of 56
  libraries from cdnjs, minified with terser (no comments) and also wrapped as a
  webpack chunk: retire.js `--deep` found 87, jsinv 56 before and 89 now, with none
  that retire.js finds and jsinv misses. Unminified: retire.js 148, jsinv 155. New
  rules cover jQuery, jQuery UI, Ember, Dojo, Handlebars, DOMPurify, Axios, Lodash,
  ua-parser-js, highlight.js, zrender and CKEditor 5, matching code structure the
  way retire.js's AST queries do. A rule can name the version's variable
  (`(?P<ref>...)`), resolved to its nearest earlier `name="x.y.z"`.
- **retire.js extractors jsinv skipped:** `filecontentreplace` (TinyMCE, Dojo,
  three.js, jQuery) in all engines; file SHA-1 `hashes` in the browser and Burp
  (the CLI had them).
- **Browser: retire.js's in-page version reads** (`func`, 49 expressions) come from
  the loaded database and are read as property paths (`jQuery.fn.jquery`), never
  executed. The 10 that need more (TinyMCE's `tinyMCE`, pendo, three.js's
  `__THREE__`, jPlayer, ...) are jsinv probes. `tests/collector-funcs.mjs`.
- **Browser: a library found by a named probe is no longer listed again** under its
  global's name (`window._` showed as Lodash and as "_").
- **Advisories with no CVE or GHSA** show retire.js's own number or the issue
  number instead of a blank ID, in every engine.
- **Burp (Java): a retire.js pattern no longer kills the scan of a large file.**
  easyXDM's `(?:.|\r|\n)+` overflowed Java's regex stack and the file's whole
  retire.js scan was lost; it is rewritten to the equivalent `[\s\S]+`, and one
  failing pattern now only skips itself.
- **Prototype.js, Alpine.js, Next.js and three.js now get their retire.js CVEs.**
  retire.js names them without the dot (`prototypejs`), so the lookup missed and the
  library showed with no advisories, in every engine. Names ending in `.js` now also
  match the dotless form. `tests/engine-parity.mjs` checks all four in Python,
  JavaScript and Java, and that Angular is still not matched to AngularJS.

### Firefox and addons.mozilla.org
- **Firefox 140 or newer, desktop only.** 140 is where `data_collection_permissions`
  (required by AMO) works; ESR 128 is end-of-life. Android is no longer declared:
  export and downloads do not work there.
- Reviewed against Mozilla's linter and add-on policies: the unused `scripting`
  permission is gone; the panel builds its DOM without `innerHTML`; no database
  content is executed; the description no longer names another product.
  `docs/amo-submission.md` has the reviewer notes, permission reasons, listing
  text and build steps.

### Added
- **Browser: In-scope only** (Scan menu, and Settings). Pages outside the engagement
  scope are not scanned and are sent no request; findings already collected for them
  are hidden, not deleted, until it is unticked. Scope is Burp's own Target › Scope
  when Burp sync is on, otherwise a host list in Settings (`acme.tld`, `*.client.tld`,
  `host:8443`). It is judged on the page, so a CDN library an in-scope page loads still
  counts. `tests/scope-test.mjs` covers Burp's simple and advanced rules; the browser
  end-to-end test drives it in Chromium.
- **Both Burp extensions send their Target › Scope with the sync payload.**
- **Firefox: a signed, permanent install.** With addons.mozilla.org API keys stored as
  repository secrets, the release workflow signs the Firefox build (unlisted: nothing is
  published on AMO) and attaches `jsinv-firefox-signed.xpi`. The Firefox manifest
  declares `data_collection_permissions: none`, which Mozilla requires of new add-ons.

## [3.0.0-beta.1]

A public beta: published as a GitHub pre-release. 2.3.x stays the stable line.
The plan for the rest of 3.0 is in the roadmap document linked from the release.

### Added
- **Burp extension on the Montoya API (Java), `jsinv-montoya.jar`.** It does what the
  Jython extension does, with no Jython to install: passive capture, Proxy history and
  Site map import, the active scan with its logout and delete guard, one-click
  retire.js and OSV updates, Burp issues, In-scope only, browser sync, CSV and
  Markdown export, Self-test and Diagnostics. Analysis runs on worker threads; the
  proxy handler only queues responses, and drops the oldest waiting one rather than
  slow Burp down. Messages are kept as temp-file copies, as PortSwigger asks.
  The Jython extension still ships during the beta.
- **One detection engine in three languages, held identical by tests.**
  `gen_js_rules.py` now also writes `burp/src/main/resources/jsinv/rules.json`, which
  the Java engine loads. `tests/engine-parity.mjs` runs Python, JavaScript and Java on
  the same inputs and fails on any difference in component, version, line, column or
  evidence; `tests/osv-parity.mjs` and `tests/sync_server_test.py` now cover Java too.
- **The Burp extension is tested without Burp.** `burp/src/test/java/jsinv/FakeBurp.java`
  stands in for the Montoya API, so CI runs the real handler, queue, issues, scope
  filter, active scan, sync server and unload (`gradle fakeBurpTest`, 23 checks).

### Fixed
- **Browser extension: an OSV advisory ending at 2.29.9 no longer matches 2.29.10.**
  Versions were compared as text there, so "10" sorted below "9". Snyk ranges and the
  "fixed in" version had the same flaw.
- **One rule for comparing versions, everywhere.** A missing part now counts as zero,
  so a site on 2.0 counts as fixed by an advisory that says 2.0.0. Python treated
  2.0 as older than 2.0.0 and reported it as still vulnerable; JavaScript already
  padded. Version numbers too long for a JavaScript number are now compared exactly.

### Changed
- Version `3.0.0-beta.1`. Browsers accept only numbers, so the extension manifests
  carry `3.0.0.1`; Chromium shows the full name.
- CI and releases build the jar with Java 21 and Gradle; the release attaches it, and
  a tag with a suffix is published as a pre-release.


## [2.3.4]

### Fixed
- **CLI: `-H` and `--cookie` go only to the hosts you gave.** They were sent with
  every request, so a CDN script, a third-party link or a redirect to another host
  received the target's session cookie and Authorization header. Now they go only to
  the seed URLs' hosts, and are dropped when a redirect leaves that host (with or
  without `requests` installed).
- **Crawlers: `.json` URLs are no longer assumed safe.** `/users/sign_out.json` and
  `/item/5/delete.json` are actions, not static files, and are now skipped like any
  other logout or delete link.
- **Burp active scan: a redirect into `/logout` is not followed.** A safe-looking link
  that redirected to a logout or delete URL ended the session; the redirect target now
  gets the same check as a link.
- **Burp: "In-scope only" also limits re-scoring.** Re-scoring after a database update
  raised Burp issues for hidden out-of-scope rows; it now raises them only for rows
  in scope, and outside the lock the proxy listener waits on.
- **Browser: one database load at a time.** Several popup messages at once each
  started a full OSV load (about a second and 200 MB each); they now share one.

### Changed
- **Burp skips images, fonts and media before reading them.** Every proxied response
  was decoded to text and copied to a temp file before being dropped as uninteresting.
  The analysis queue is now bounded, so importing a large proxy history cannot hold
  every body in memory at once. Import and Send-to log how many were skipped.

### Removed
- Burp: an unused copy of each host's last request/response written to temp files.

### Tests
- `tests/cred_scope_test.py`: the CLI sends credentials to the target only, never to
  another host, by link or by redirect.
- `tests/osv-parity.mjs`: OSV records give the same findings in Python and in the
  extension.
- The browser end-to-end test waits for the extension before loading the first page,
  and no longer uses a system proxy that bypassed its download block.

## [2.3.3]

### Added
- **Burp: Databases › Update databases.** Downloads the latest retire.js and OSV npm
  data, checks each new file loads, keeps it in `~/.jsinv` and re-scores everything
  already found. A failed download leaves the copy in use untouched. Progress shows in
  the status line and the Log tab.
- **Both extensions download missing databases by themselves.** Burp does it when
  the extension loads; the browser does it when its service worker starts, retrying
  at most hourly while offline. A setting turns this off in each (Burp: Databases ›
  *Download missing databases automatically*; browser: Settings), for engagements
  where the tool must contact nothing but the target.
- **Crawlers skip logout and destructive links.** The CLI crawl and the Burp active
  scan no longer request `/logout`, `/item/7/delete`, `?action=signout` and the like,
  which ended the session being crawled with, or worse. Skipped URLs are listed.
  `--allow-unsafe-links` (CLI) and Tools › *Active scan follows logout/delete links*
  (Burp) restore the old behaviour.
- **Reports state the vulnerability data used** (Markdown header, JSON
  `vulnerability_data`), so "0 known-vulnerable" with no database loaded cannot be
  read as a clean result.
- **Info severity has its own count** in the Burp tab and the browser panel. A
  component with only Info advisories was counted as "No known issue".
- CLI exit codes: `2` when the run cannot start (including a database named on the
  command line that does not load, or an output folder that does not exist, checked
  before scanning), `3` when the target never answered.
- `tests/output_test.py` and `tests/export-test.mjs`: CSV and Markdown output against
  hostile input, and the unsafe-link rules. Both run in `check.ps1`, `check.sh` and CI.

### Changed
- Burp loads databases in the background, so a large OSV archive no longer holds up
  Burp while the extension starts. `~/.jsinv` is searched first.
- OSV records are cut down on import to the fields matching and reporting use, the same
  cut the browser extension makes. The 230,000-record npm archive no longer exhausts
  Burp's memory, and under Jython it is read through Java's unzip: 17 seconds instead
  of over two minutes. Like the browser, OSV summaries are capped at 240 characters, which applies to
  the CLI's output too.

### Security
- **CSV formula injection.** Component names and evidence come from the target: a
  generator tag of `=HYPERLINK(...)` became a live formula in all three CSV exports.
  Cells starting with `=`, `+`, `-` or `@` are now prefixed with `'`.
- **Markdown and Burp issue HTML injection.** Target-controlled names rendered as
  links, emphasis or HTML in Markdown reports and in Burp's issue detail. Both are
  now escaped.
- **Burp active scan left the target.** With *In-scope only* off it followed links to
  any site, to full depth, and guessed `.map` files on third-party CDNs. It now
  crawls only the scanned host and fetches just the scripts and stylesheets pages
  load from elsewhere. Passive capture fetches `.map` files only from in-scope hosts.

### Fixed
- **CSV and Markdown export.** Burp's save dialog added no extension, had no file
  type, suggested no name and replaced files without asking; it now does all four.
  Burp's exports crashed on any non-ASCII name (CSV cut short, Markdown empty), and
  its CSV turned `"` into `'`. The browser CSV did not quote a cell holding a
  carriage return. All CSV is now RFC 4180 with a UTF-8 BOM so Excel reads it.
- **Burp: right-click › Active scan scanned the previously selected host.**
- **Burp counted locations twice**: its own requests came back through the HTTP
  listener, and re-analysing a file added its locations again.
- **Burp: a URL first seen as `304`, a redirect or an error was never analysed**,
  even when a full response arrived later.
- **Burp: new findings cleared the table selection** and reset the evidence pane.
- **Burp: Clear results** let a running active scan and queued responses refill the
  table.
- **Burp filter** now matches CVE and advisory IDs and every file, not only the first.
- **Burp exports report failures in a dialog**, not only in the Log tab.
- **CLI: a run piped or redirected on Windows crashed** on the first non-ASCII
  component name and wrote no report.
- **CLI decoded pages without a charset as Latin-1**, so `Ünïcode` became `Ãœnïcode`.
  It now tries UTF-8 first.
- **CLI: a database named on the command line that failed to load, an unreachable
  target and an output folder that did not exist all exited 0**, after a full scan
  in the last case.
- CLI CSV evidence was Markdown-escaped.
- `Server` headers on `404` responses to probed paths were counted as evidence.
- Firefox: exports from the popup could fail, because the popup closes when the save
  dialog opens and takes its download URL with it. The background page now saves.
- Markdown: an advisory with no CVE showed `-` instead of its ID.
- **Burp: Databases › Load retire.js DB… had no effect.** The file was read but never
  added to the databases used for matching.
- Burp: loading a database again kept the old copy beside the new one; it is now
  replaced.

## [2.3.2]

### Added
- **The browser extension comes with `git clone`.** `extension/chromium/` and
  `extension/firefox/` are the build output, committed and ready to load with no
  build step. `build_ext.py` refreshes them; `build_ext.py --check` (run by CI)
  fails if they drift from `jsinv-ext/`.

### Changed
- Burp tab: severity pills and count cards are more saturated, and CVE chips on the
  selected row follow the selection colour.
- README: the Burp tab screenshot is captured in Burp's own dark theme.

### Fixed
- **Burp: ticking "In-scope only" left already-collected out-of-scope findings in
  the table.** It only filtered new traffic. It now also hides existing findings
  outside Burp's Target › Scope, and unticking brings them back (nothing is
  deleted). Severity counts, the status line, exports, "Send to Burp Issues" and
  browser sync follow the same filter. The status line shows "N of M components
  in scope", and the log warns if nothing collected is in scope.
- Burp tab: monospace text (versions, CVEs, locations) sat a few pixels higher than
  the rest of the row; every cell now centres on the capital letters.

## [2.3.1]

### Changed
- New front-page README (highlights, screenshots, install); the full manual moved
  unchanged to `docs/GUIDE.md`, with its stale counts, placeholder clone URL and
  old button names corrected.
- Examples and self-test data use placeholder domains only; two real
  organisations' domains in the 2.2.0 notes were replaced.
- The panel's Burp step shows "Synced …" without being cut off; per-host and kept
  counts moved to its tooltip.
- **The Burp tab now looks like the browser panel.** Severity count cards with a
  coloured edge replace the small dot legend (which cut "Critical" to "Critica"),
  severities are tinted pills, and the CVEs column shows the most severe CVE as a chip
  plus a "+N" chip, with the full list in its tooltip. Rows are taller. Light and dark
  Burp themes both use the browser's palette.
- README: step-by-step Burp Suite install (Jython, adding the extension, the retire.js
  database, self-test, browser sync) and a new Burp tab screenshot.

### Fixed
- **Burp tab header showed raw `<html><b>…` text** instead of the severity counts:
  Burp renders JLabel HTML as literal text. The counts are now plain labels.
- **A `generator` meta tag such as "Powered by Slider Revolution 5.4.8.1" was
  reported as a component named "Powered".** Only the first word was kept. All
  three engines and both runtime collectors now take the product name up to the
  version, after dropping "Powered by" / "Built with". Four self-test cases
  (a new `html` mode in both runners) hold the engines to it.

### Removed
- Three unreferenced screenshots from the old design.

## [2.3.0]

### Added
- **Burp → browser sync.** The Burp extension serves its findings on a
  token-gated, read-only `127.0.0.1` endpoint (Tools › Browser sync); the browser
  extension pairs with it once and pulls every minute and on panel open. Burp's
  findings join the page's own by host, tagged **Burp**, and are kept until
  cleared by hand.
- **One-click database update** in the panel and in Settings: downloads and loads
  the latest retire.js and OSV npm data and shows when each was last updated.

### Changed
- The panel is a left-to-right workflow (Databases → Scan → Burp → Export); the
  severity tiles double as filters, replacing the All / Vulnerable / Versioned
  toggles; export formats moved into one menu; Self-test lives in Settings only.
- **Burp tab redesigned.** A header with the status line and a severity summary
  bar; one toolbar (Capture switches, then Import, Databases, Export and Tools
  menus, and the filter); active scan on its own row. The table leads with a
  coloured Severity column, sorts by it by default, uses monospace for versions,
  CVEs and locations, and follows Burp's light or dark theme.
- **Browser panel and settings restyled** for light and dark, with a new logo
  (the dot of the "j" is the red flag) and a 32 px icon for high-DPI toolbars.
- `tests/sync_server_test.py` holds the Burp sync endpoint to its refusals
  (token, Host header, read-only, no CORS); CI and both check scripts run it.

## [2.2.0]

A full audit of all three front ends, and every finding from it. Details, with
the reproduction for each, are in `docs/audit-2026-12.md`.

### Fixed — detection
- **Only the first match per signature was reported, so a vulnerable library in
  a bundle that carried two copies was never mentioned at all.** A file holding
  `jQuery.fn.jquery="3.7.1"` followed by `jQuery.fn.jquery="1.12.4"` reported
  only 3.7.1, and the version with CVE-2020-11022/11023 was silently absent.
  Concatenated vendor bundles do this routinely. All three front ends were
  affected, and the 54-case self-test passed throughout, because every case was
  a single-component string. Signatures now report every distinct version, up to
  `MAX_SIG_VERSIONS` (12) per signature. Two self-test cases cover it.
- **A CVSS 9.8 Critical was reported with no severity and sorted below Info.**
  OSV and GHSA records frequently carry only a CVSS vector and no numeric score;
  the vector was read into a variable, a regex result was computed and discarded,
  and severity came out unknown. Added `cvss_base_score()` (and its JavaScript
  twin), a full v3.0/v3.1 base-score implementation including the Scope-changed
  formula and the spec's round-up. Five self-test cases hold both engines to the
  published scores for known vectors.
- A Snyk record with neither a semver range nor `fixedIn` marked **every** version
  vulnerable. It now matches nothing, because a false Critical in a client report
  costs more than a missed Low.
- The same advisory could appear twice when two databases spelled its CVE list
  differently (`"CVE-A, CVE-B"` against `"CVE-A"`). Merging now keys on the first
  CVE and keeps the richer list.
- `compact()` dropped the version list above 400 entries even when the record had
  no ranges to match on instead, leaving advisories that were stored, counted in
  the import total, and unable to ever fire.

### Fixed — scope and safety
- **The browser extension would fetch any URL the page named, on any host, with
  the tester's cookies.** Client-side redirect targets, manifest entries and the
  collector's script list were all followed with `credentials: "include"` and no
  scope check of any kind, so a page carrying
  `location="https://elsewhere.tld/x.js"` decided where an authenticated scanner
  went. Extension-originated requests are now limited to the page's own origin
  plus an explicit allow-list (Settings → *Stay on the page's own origin*).
  Traffic the browser actually made is observed, not originated, and is still
  always scanned. Two end-to-end assertions cover it, and both fail if the check
  is removed.
- `bridge.js` claimed page script could not reach the extension over its
  `postMessage` channel. That was false — `ev.source === window` holds for the
  page's own scripts and the marker is a constant in the MAIN world. The comment
  now describes the real trust boundary and how it is contained.
- **CLI scope widened to a whole public suffix.** Scope was the last two labels
  of the hostname, so a target on `app.target.co.in` put every `*.co.in` host in
  scope, `unrelated-bank.co.in` included; likewise `co.uk`, `com.au`, `gov.uk`. Scope
  is now the exact host plus its subdomains, which needs no public-suffix list,
  and `--allow-domain` widens it deliberately.
- **`--no-redirect-scope` did nothing.** It gated only the log line while scope
  was widened regardless, so the one flag for holding a crawl inside the
  engagement silently stopped reporting instead of stopping. It now governs the
  widening, and covers client-side redirects too — a `location=` string in a
  response body is far weaker evidence than a 3xx and trivially attacker-chosen.
  Redirect targets are still queued either way; the normal scope test decides.
- The Burp active scan followed `Location` headers out of scope even with
  *In-scope only* ticked, while `_discover` applied the filter to links. Both
  paths now use the same test.

### Fixed — concurrency and data loss
- **With two tabs scanning, one tab's findings were lost.** `persist()` held a
  single pending tab id and its timer closed over the first caller's, so any
  other tab's writes inside the 400 ms window returned early and were never
  rescheduled — and MV3 recycles the worker aggressively, taking the in-memory
  state with it. It now drains a set of dirty tabs.
- **The Burp active scan collapsed to a single thread within three seconds.**
  Workers exited on an empty-queue timeout, so while the first worker waited on
  the seed response every other worker quit for good; the scan then ran
  single-threaded and could stop with URLs still queued while logging "active
  scan done". Workers now track in-flight work and exit only when there is none.
  Measured on a 4 s-per-fetch fixture: 8 of 8 workers alive and 31 fetches in
  20 s, against 1 worker and 5 fetches before.

### Fixed — silent truncation and dead ends
- `detect()` cuts each file at the scan limit, and nothing said so. A 5 MB bundle
  lost everything past 4 MB with no warning, which breaks the project's own rule
  R4. The CLI now lists the files it truncated, the Burp extension logs each one,
  and the browser extension records it in the popup's errors.
- "Deep scan" refilled the seen-set with exactly the assets it was about to
  re-fetch, guaranteeing every one was skipped: its headline job was a no-op and
  only new manifest chunks were ever scanned.
- `onBeforeRedirect` pushed straight onto the redirect list, bypassing
  `noteRedirect()` and therefore both the self-hop guard and the 50-entry cap, so
  a redirect loop grew the list without limit.

### Changed — speed
- Manifest probes and discovered assets are fetched six at a time instead of
  strictly one after another. Sixteen blind probes used to cost sixteen round
  trips before the badge could update.
- The toolbar badge is debounced. It ran a full `consolidate()` after *every*
  completed request — measured at 12 ms over 4,800 findings, repeated per asset.
- The CLI crawl is one continuous work queue rather than a level-synchronous
  BFS, which idled the pool at every depth boundary waiting for the slowest URL.
- Per-tab findings are capped at 50,000, and the cap is reported rather than
  silently applied.

### Added
- `docs/audit-2026-12.md` — the audit, each finding with its reproduction, the
  fix, and the test that locks it in.
- Settings: *Stay on the page's own origin* and *Also in scope*.
- The popup reports how many off-origin assets it declined to request, so a
  narrower scope never looks like a clean result.
- End-to-end assertions that the extension refuses an off-origin redirect target.

## [2.1.1]
### Fixed
- The JavaScript self-test never ran on Windows. Its entry-point check used
  ``import.meta.url === `file://${process.argv[1]}` ``, which is POSIX-only: on
  Windows `import.meta.url` is `file:///C:/...` while `argv[1]` is `C:\...`, so
  the comparison never matched, the block never ran, and node exited 0 having
  tested nothing. Now uses `pathToFileURL`.
- `check.ps1` had a `;` inside a parenthesised expression, which PowerShell
  rejects at parse time, so the whole script failed to load.
- Generated files were written in Python text mode and came out CRLF on Windows,
  which made the drift guard report `rules.js` stale on every run.

### Added
- `tests/ps_lint.py`, run by CI, checks `check.ps1` for parse-fatal constructs.
  It is the one file no CI runner can execute.
- Both runners and CI now require a self-test to print its summary line, not
  merely exit 0 — a command that succeeds having done nothing is the failure
  mode that hid the Windows bug.

## [2.1.0]
### Added
- Firefox and Zen build. One source, two manifests, emitted by `build_ext.py`;
  the build asserts the shared files are byte-identical between targets.
- `platform.js` API shim so `browser.*` and `chrome.*` behave the same.
- Host-access diagnostics and a Grant button, because Firefox MV3 treats host
  permissions as opt-in and an ungranted add-on looks like one that found nothing.
- A classic-script background bundle for Firefox builds that do not load ES
  module background pages.
- The popup names a non-responding background instead of rendering an empty list.

## [2.0.0]
### Added
- Chromium extension (Manifest V3): MAIN-world runtime collector, static scanning
  of every loaded asset, sourcemap extraction, service-worker and asset-manifest
  probing, severity-sorted triage UI, JSON/CSV/Markdown/CLI exports.
- OSV.dev and Snyk alongside retire.js, with severity normalised across all three
  and the higher rating winning on disagreement.
- OSV `all.zip` is read directly in the browser; records are pruned on import
  (measured 98x smaller) so a full npm archive fits in IndexedDB.
- Redirect-chain handling: every hop is fingerprinted, including meta-refresh and
  JS `location` hops that no HTTP client follows.
- `--browser-json` to merge runtime versions collected in the browser.
- `--grep` to find evidence for a component the signatures miss.

### Changed
- One detection engine (`jsinv_core.py`) shared by the CLI and the Burp
  extension, and generated into JavaScript for the browser extension. Replaces
  hand-copied detector tables that had drifted to 49 signatures against 79.
- Every fixed bug is now a case in the self-test suite, run identically by all
  three front-ends.
