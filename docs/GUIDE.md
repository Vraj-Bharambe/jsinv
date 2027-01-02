# jsinv: full guide

The front page is [README.md](../README.md). This is the complete manual.

Client-side component inventory for web application assessments. Finds JavaScript
libraries with **versions, file paths and CVE severity**, including the ones
ordinary scanners miss: lazily loaded chunks, sourcemap contents, unbundled
`node_modules`, service-worker precache manifests, and components whose version
only exists at runtime.

Ships as a CLI, a Burp Suite extension, and a browser extension for Chromium and
Firefox/Zen — all three driven by one detection engine with a shared regression
suite.

![The triage panel](screenshots/browser-panel.png)

```bash
git clone https://github.com/Vraj-Bharambe/jsinv.git && cd jsinv
python3 jsinv.py --selftest        # verify the engine
python3 build_ext.py               # build both browser extensions into dist/
```

On Windows substitute `python` for `python3` throughout.

---

```
jsinv_core.py      detection engine and link discovery, imported by the CLI and jsinv_burp.py; the reference the ports follow
jsinv.py           command line scanner (Python 3)
burp/              Burp Suite extension (Java, Montoya API), a port of jsinv_core.py
jsinv_burp.py      Burp Suite extension, Python build (Jython 2.7); needs jsinv_core.py beside it
jsinv-ext/         browser extension source (Manifest V3), one source for both engines
extension/         ready-to-load builds (chromium/, firefox/), generated - load, don't edit
build_ext.py       refreshes extension/, emits dist/ and the packages, lints portability
gen_js_rules.py    emits jsinv-ext/rules.js from jsinv_core.py - run after any rule change
jsinv-collect.js   browser console collector - runtime versions + real resource list
build_windows.bat  builds a standalone jsinv.exe
```

Three front-ends, one detection engine. The CLI and the Python Burp build import
`jsinv_core.py` directly; the browser extension (JavaScript) and the Burp extension
(Java) cannot, so their rules are **generated** from the same tables rather than retyped. All three run the
identical regression suite, and that is the parity contract.

## Why it is built this way

Three architectural facts drive the whole design:

**1. One detection engine, imported by both front-ends.** The previous version
duplicated the detector tables into the extension by hand; they drifted to 49
signatures vs the CLI's 79, so the extension silently under-reported on the same
target. `jsinv_core.py` is now the only copy. `--selftest` and **Run self-test** in the
extension's Settings run the identical suite, so the two cannot disagree.

**2. Not every component ships a version.** Production builds tree-shake version
strings. Lit is the canonical case: `litHtmlVersions.push("2.8.0")` only exists in
dev builds, so in production the string `2.8.0` is nowhere in the file. The tool
reports the component with an empty version off its internal brand markers
(`_$litType$`, `_$litElement$`) - which is exactly what Wappalyzer does.

**3. Static scanning cannot see runtime state.** Wappalyzer is instant and
accurate because it reads `window.jQuery.fn.jquery` off a live object in a page
that already executed. We re-download and parse files. The fix is not a better
regex - it is to use the browser as an oracle via `jsinv-collect.js`, and use the
file-based tooling for what the browser cannot see (sourcemaps, chunks never
executed, dead code paths).

## Start here

```bash
python3 jsinv.py --selftest          # the regression suite, every check should pass
```

Every case in that suite is a bug that was found and fixed. Run it after any
change to signatures - a failure means a real regression.

## Typical workflows

**Dynamic SPA where libraries load after specific actions** (the hard case):

```bash
# 1. Browse the app: log in, open every major screen, trigger the lazy routes.
# 2. Paste jsinv-collect.js into DevTools Console. It copies JSON to the clipboard.
# 3. Merge runtime truth with static scanning:
python3 jsinv.py --browser-json collected.json -u https://app.target.tld/ \
    --proxy http://127.0.0.1:8080 -H "Cookie: SESSION=..." --md inv.md
```

The collector contributes exact runtime versions **and** every resource URL the
browser actually fetched, so the crawler goes straight to real files instead of
guessing. Re-run it after exercising more of the app; results merge.

**From a capture** (no live traffic needed):

```bash
python3 jsinv.py --har capture.har --md inv.md       # Burp/Chrome HAR, uses cached bodies
python3 jsinv.py -d ./webroot --csv inv.csv          # local files, unpacked bundle, APK assets
python3 jsinv.py -u https://app/ --sbom inv.cdx.json # CycloneDX SBOM
```

**Burp extension** - passive over all traffic, plus an active pass that re-walks a
host with your live session hunting manifests, service workers, sourcemaps and
lazy chunks (GET only). Results land in the extension tab *and* the Issues tab.

## Browser extension (Chromium and Firefox/Zen)

A clone already holds both builds, ready to load: `extension/chromium/` and
`extension/firefox/`. They are generated by `build_ext.py` and committed so no build
step is needed; do not edit them by hand. After changing `jsinv-ext/`, run:

```bash
python3 build_ext.py        # refreshes extension/, emits dist/ for both engines, packages them
```

CI runs `build_ext.py --check` and fails if `extension/` no longer matches the source.

| Build | Load it with |
|---|---|
| `extension/chromium/` (or `dist/jsinv-chromium/`) | `chrome://extensions` → Developer mode → **Load unpacked** |
| `extension/firefox/` (or `dist/jsinv-firefox/`) | `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on** → pick `manifest.json` |
| `dist/jsinv-firefox-classic/` | same, only if the normal Firefox build's background never starts |

Chromium covers Chrome, Edge and Brave; the Firefox build covers Firefox, Zen,
LibreWolf and Floorp.

**One source, two builds.** Everything in `jsinv-ext/` is byte-for-byte identical
in both outputs — the build script asserts it — and only `manifest.json` differs,
because the engines genuinely disagree: Chromium MV3 wants a service worker,
Firefox MV3 has no extension service workers and wants an event page; Chromium
reads `options_page`, Firefox wants `options_ui`; Firefox needs
`browser_specific_settings.gecko.id` or it will not persist storage. The runtime
API difference (`browser.*` returns promises, `chrome.*` does not on Firefox) is
handled once in `platform.js`, which the Chromium end-to-end test exercises.

`build_ext.py` also runs a portability lint that fails on engine-specific API use
and on the manifest mistakes that make an add-on install and then do nothing.

### The panel, left to right

The popup is four numbered steps in the order the work is done, then the results:

1. **Databases** downloads the latest retire.js and OSV npm data straight from
   their publishers and loads them, in one click. The step says when they were
   last updated and turns amber after a week. A fresh install downloads both by
   itself; offline, it retries at most hourly. The OSV npm archive is over 200 MB,
   so the first update takes a few minutes; it carries on in the background if
   the panel closes. Offline hosts can still load the files by hand in Settings.
2. **Scan** rescans the page; its menu holds **Deep scan**.
3. **Burp** pulls findings from the Burp extension (below).
4. **Export** offers the Markdown report, CSV, JSON, SBOM, and the CLI hand-off.

The severity tiles under the steps are also filters: click **High** to see only
High, click it again to see everything.

### Burp findings in the browser

The Burp extension can serve what it found to the browser extension, so components
Burp saw (including ones only an active scan reached) appear beside the page you
have open, tagged **Burp**.

1. In Burp: **Tools ▾ › Browser sync**, then **Tools ▾ › Copy browser pairing code**.
2. In the extension's Settings, paste the code into **Burp connection**.

The browser pulls every minute and whenever the panel opens. Findings are matched
to the page by host, and they are **kept until you clear them** (Burp step menu or
Settings): restarting Burp or the browser, or Burp's table being cleared, does not
remove them. The endpoint is read-only, listens on `127.0.0.1:27850` only, needs
the pairing token, rejects foreign `Host` headers (DNS rebinding) and sends no CORS
headers, so a web page cannot read it. Sync is off until you turn it on.

### Two things that bite on Firefox specifically

**Site access is opt-in.** Firefox treats Manifest V3 host permissions as
requestable rather than granted, so the add-on can install and still be unable to
fetch page assets — which looks exactly like "it found nothing". Diagnostics
reports `host access: granted / NOT GRANTED`, and there is a **Grant site access**
button in Settings.

**A temporary add-on does not survive a restart.** `about:debugging` loading is
per-session. To keep it, either sign the `.xpi` through AMO (unlisted/self-hosted
signing is free), or run a build where signature enforcement can be disabled
(Developer Edition, Nightly or ESR, with `xpinstall.signatures.required=false` in
`about:config`).

**If the panel says the background is not responding** on Firefox, that build does
not load ES-module background pages. Use `dist/jsinv-firefox-classic/`, which ships
the same code flattened into one classic script — verified by running that exact
bundle end to end.

This is the strongest position the tool can occupy, because it gets the runtime
oracle. A content script in the MAIN world reads versions off live page objects the
way Wappalyzer does - `window.jQuery.fn.jquery`, `window.litHtmlVersions` - which is
instant, exact, and works for components whose version string exists in no file at
all. It also reads `performance.getEntriesByType("resource")`, the real list of
everything the page fetched, lazy chunks included.

The service worker then does the half the page cannot: it fetches and statically
scans every asset, follows sourcemaps (including blind `.map` probes), reads
service workers and asset manifests to reach chunks the user never triggered, and
resolves Next.js build manifests from the buildId. Requests carry your browser
session, so authenticated chunks are reachable.

The panel is a triage view: a proportional severity bar answers "is this page bad"
before any reading, rows are **sorted and led by severity** (alphabetical is what a
generic inventory does), and clicking a row expands the CVEs, fixed-in versions and
every evidence location in place. Exports: JSON, CSV, Markdown, SBOM, and **For CLI**,
which writes the exact shape `jsinv.py --browser-json` consumes so a browser session
can hand off to a full crawl.

Databases update in one click (step 1 in the panel, or Settings) and re-score
everything already collected, so there is no need to rescan. **Run self-test** in
Settings runs the same checks as
`jsinv.py --selftest`, and **Diagnostics** says plainly why a scan produced nothing.

One honest limitation: MV3 service workers are killed when idle, so on a cold start
the very first requests of a navigation can be missed by `webRequest`. The content
script reports its own document at `document_start` - which survives a cold worker
and wakes it - so pages in a redirect chain are still fingerprinted; what can be lost
is the log of an intermediate 3xx hop, whose body is empty anyway. Rescan closes it.

### Changing detection

Edit `jsinv_core.py`, never `jsinv-ext/rules.js`, then:

```bash
python3 gen_js_rules.py        # regenerate the JS rules
python3 jsinv.py --selftest    # Python engine
node jsinv-ext/selftest.js     # JavaScript engine - must report the same numbers
```

The generator refuses to emit a file if a pattern uses Python-only regex syntax
that JavaScript cannot express, so the two engines cannot silently diverge.

## Redirects

Login and SSO flows hop through several pages, and **each hop is a page in its own
right** - an interstitial or consent screen loads its own scripts, and those
libraries are part of the attack surface even though the browser leaves the page in
milliseconds. Scanning only the landing page misses them.

Handled, in both the CLI and the extension:

| Hop type | Behaviour |
|---|---|
| HTTP 3xx chain | every intermediate response is fingerprinted, not just the final page |
| `<meta http-equiv="refresh">` | followed (no HTTP client does this for you) |
| `location = `, `location.href = `, `location.replace/assign()` | followed |
| redirect to a different host (app.tld -> sso.idp.tld) | CLI: that host joins the crawl scope, unless `--no-redirect-scope`. Extension: the hop is recorded, and fetched only if the host is in scope |

The Burp extension follows redirects manually because `makeHttpRequest()` does not
follow 3xx at all - previously an active scan dead-ended on the first redirect with
an empty body.

The redirect chain is printed after the inventory, stored under `redirect_chains`
in the JSON output, and listed in the extension's Diagnostics.

Opt out with `--no-client-redirects` (skip meta/JS hops) or `--no-redirect-scope`
(do not widen scope to redirected hosts, 3xx and client-side alike). Redirect
loops are bounded: 10 hops in the extension, and the CLI's HTTP client enforces
its own limit.

## Staying inside scope

This tool runs against systems under a rules-of-engagement document, so it is
deliberate about which hosts it will talk to. A redirect target or a manifest
entry is **content from the target**, and following one blindly lets the system
under test choose where your authenticated scanner goes.

| | Default |
|---|---|
| CLI | the seed host and its subdomains. `--allow-domain <regex>` widens it, `--all-domains` removes it. A redirect widens it unless `--no-redirect-scope`. Assets (`.js`, `.css`, `.map`, `.json`) are fetched from any host, because third-party CDNs are the point |
| Browser extension | requests the extension *originates* - manifest entries, `.map` probes, redirect targets, the page's reported script list - are limited to the page's own origin, plus whatever you list under Settings → *Also in scope*. Everything the browser actually loaded is scanned wherever it came from |
| Burp extension | Burp's own Target > Scope, when "In-scope only" is ticked. It applies to discovered links and to `Location` headers alike. With it off, the active scan crawls only the host it was started on; on other hosts it fetches just the scripts and stylesheets a page loads, never another site's pages or guessed `.map` files. Passive capture fetches `.map` files only from in-scope hosts |

### Links that log out or delete

A `GET` is not always harmless. Following `/logout` ends the session an
authenticated crawl depends on, and some applications still delete or unsubscribe
on a plain link. The CLI crawler and the Burp active scan therefore do not request
URLs whose path or query names such an action: logout, logoff, sign-out,
end-session, delete, destroy, remove, unsubscribe, deactivate, revoke, terminate,
disconnect, disable, uninstall, purge, wipe. The word must stand on its own, so
`reset.css`, `delete-modal.js` or a host called `logout.example` are still fetched,
and static assets are always fetched. What was skipped is listed at the end of the
run (CLI) or in the Log tab (Burp). `--allow-unsafe-links` (CLI) and
**Tools › Active scan follows logout/delete links** (Burp) turn this off.

The popup reports how many off-origin assets it declined to request, so a
narrower scope never looks like a clean result. Turning the extension's limit
off (Settings → *Stay on the page's own origin*) is supported, and means the
pages you visit can direct authenticated requests anywhere.

Scope is the exact host plus its subdomains, not the registrable domain. Taking
the last two labels - which is what this used to do - puts every `*.co.in` or
`*.co.uk` host in scope the moment your target sits on one.

## Vulnerability databases and severity

Three sources, merged. Each advisory keeps its origin, and where sources disagree on
severity the **higher** one wins - under-reporting severity in a pentest report is
the worse error. Severity is normalised to **Critical / High / Medium / Low** across
all of them (retire.js says `high`, GHSA says `MODERATE`, Snyk says `critical`, some
records carry only a CVSS score - all end up on one scale).

Records carrying **only a CVSS vector** and no numeric score are scored properly
rather than left blank: the v3.0/v3.1 base score is computed from the vector, so
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` reports as Critical (9.8) and not
as "-". This matters because an unknown severity sorts *below* Info, which is
exactly where the worst advisories used to end up.

A record that says nothing about which versions it affects - no range and no
fixed version - matches nothing rather than everything. A hand-written entry
needs a `semver.vulnerable` range or a `fixedIn` to be usable.

**1. retire.js** - free, bundled workflow, loads automatically:
```bash
curl -sO https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v2.json
```

**2. OSV.dev** - free, no authentication, aggregates the GitHub Advisory Database,
and carries proper CVSS severity. Bulk-downloadable, so it works on an isolated
engagement host:
```bash
curl -sO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip
python3 jsinv.py -u https://target.tld/ --osv all.zip         # or a folder, if unzipped
```

Note this is **one JSON file per advisory**, tens of thousands of them, so feed the
archive itself rather than unzipping and selecting files. The Chromium extension
reads the `.zip` natively for the same reason (**Load all.zip** in its settings);
it also accepts an unzipped folder or individual files. Advisories are pruned on
import to the fields severity lookup needs, which takes a full npm archive from a
few hundred megabytes down to a few.

**3. Snyk** - Snyk's database is **proprietary and not publicly downloadable**, and
redistributing it would breach their terms, so nothing ships here. Use your own
Snyk access and feed the output in:
```bash
snyk test --json > snyk.json          # requires your own Snyk account
python3 jsinv.py -u https://target.tld/ --snyk snyk.json
```
It also accepts a Snyk API response, or a hand-maintained map:
```json
{"lodash": [{"severity": "critical", "id": "SNYK-JS-LODASH-1040724",
             "title": "Command Injection", "fixedIn": ["4.17.21"],
             "identifiers": {"CVE": ["CVE-2021-23337"]},
             "semver": {"vulnerable": ["<4.17.21"]}, "cvssScore": 9.1}]}
```

All three together:
```bash
python3 jsinv.py -u https://target.tld/ \
  --retire-db jsrepository-v2.json --osv osv-npm/ --snyk snyk.json --md inv.md
```

In the **Burp extension**, **Databases ▾ › Update databases** downloads the latest
retire.js and OSV npm data from the same URLs, checks each new file loads, then
keeps it in `~/.jsinv` (`jsrepository-v2.json`, `osv-npm.zip`); a failed download
leaves the copy in use untouched. If either is missing when the extension loads, it
downloads it by itself. Progress shows in the status line and the Log tab.

On start it loads what is on disk, looking in `~/.jsinv` first, then beside
the jar, the working folder and your home folder, for `jsrepository-v2.json`,
`osv-npm/` (or `osv-npm.zip`) and `snyk.json`. Loading runs in the background: the
full OSV archive takes a few seconds. *Load retire.js DB…*, *Load OSV…*
and *Load Snyk JSON…* take files by hand for offline hosts. Loading or updating a
database mid-session re-scores everything already collected - no rescan needed.

The extension's table has a **Severity** column showing the highest severity per
component with the advisory count, sorted Critical-first (alphabetical sorting would
give Critical, High, Low, Medium, which is actively misleading). Burp has no Critical
tier, so a Critical component is raised as a High issue with `[Critical]` in the
issue name.

## CVE mapping

```bash
curl -sO https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v2.json
```

Put it beside `jsinv.py` (or the exe) and it loads
automatically - no flag, no button.

## When something is missed

Do not guess. Find the evidence:

```bash
python3 jsinv.py -u https://target.tld/ --grep 'litHtml|_\$litType\$'
```

`--grep` reports raw regex matches with `file:line:col`, independent of any
signature. In DevTools, Sources -> Ctrl+Shift+F searches every loaded file for the
same string. Between them you learn whether the version is absent from the build
(nothing to find - report the component without a version) or present in a form no
signature matches (send me the line, it becomes a new signature **and** a new
self-test case).

Add your own signatures without touching code:

```bash
python3 jsinv.py --signatures mysigs.json -u https://target.tld/
```
```json
{"signatures": [["Internal SDK", "internal-sdk[\\s\\S]{0,80}?v([0-9.]+)"]],
 "markers":    [["Internal SDK", "__INTERNAL_SDK__"]]}
```

## Reading the output

`CONF` is how much to trust the version before it goes in a report:

| Confidence | Meaning |
|---|---|
| high | runtime read, `package.json` fragment, file hash, or the library's own version constant |
| medium | license banner, internal brand marker, or path |
| low | presence only, no version |

`HITS` is how many independent places confirmed it. A `high` row with 3 hits is
report-ready; a single `medium` hit is worth eyeballing in the evidence section.
An empty version means the component was identified but ships no version string -
normal for production builds, not a failure.

Every report states which vulnerability data it was checked against
(*Vulnerability data* in the Markdown header, `vulnerability_data` in JSON). "0
known-vulnerable" with *none loaded* means nothing was checked, not that nothing
was found.

**CSV** files are UTF-8 with a byte-order mark, so Excel shows non-ASCII names
correctly, and are quoted per RFC 4180. A cell that would start with `=`, `+`, `-`
or `@` is prefixed with `'`: component names and evidence come from the target,
and a generator tag of `=HYPERLINK(...)` must not become a live formula in the
report reader's spreadsheet. **Markdown** escapes the same text so it cannot
render as links, emphasis or HTML.

**SBOM** is CycloneDX 1.6 JSON: `--sbom inv.cdx.json` in the CLI, **Export › SBOM** in
the browser and Burp. It lists every component with the files it was seen in, and its
known vulnerabilities. A component gets a package URL (`pkg:npm/jquery@1.12.4`) only
when its npm name is known: from jsinv's own name table, a `package.json`, an npm CDN
URL or a `node_modules` path. Other names are listed without one, because a tool that
imports the SBOM would look up advisories for whatever package a guess hit. It covers
what the scan could see, not the application's full dependency tree.

**CLI exit codes:** `0` the scan ran; `2` it could not start (a bad argument, an
output folder that does not exist, a database named with `--retire-db`, `--osv`
or `--snyk` that does not load, a `-d` path that is not a folder); `3` the target
never answered, so the empty inventory is not a clean result. A retire.js file
the CLI found by itself and cannot read is only a warning.

## Burp extension notes

- "In-scope only" defaults **off**. With it on and Burp's Target > Scope empty,
  `isInScope()` is false for everything and imports silently discard the entire
  history - that previously looked like a broken button.
- **Diagnostics** reports history size, scope counts, response counts and MIME
  breakdown, and names the specific reason an import produced nothing.
- The **Log** tab inside the extension carries everything; nothing is written only
  to Burp's easily-missed extension Output tab.
- Active scan sends **GET only**, and skips links that look like logout or
  destructive actions (see *Links that log out or delete*). GET-only alone is not
  a guarantee: some applications change state on a GET.
- Clicking **Active scan** on a request in Burp scans that request's host, whatever
  the host box showed before.
- **Clear results** also stops a running active scan and drops responses still
  waiting to be analysed; nothing from before the clear reappears.
- **Export › CSV / Markdown / SBOM** suggests `jsinv-<host>-<date>.csv`, adds the
  extension if you leave it off, and asks before replacing a file. A failed write
  is shown in a dialog, not only in the Log tab.
- A URL counts as analysed only once a real body arrived: a `304 Not Modified`,
  redirect or error does not stop the file being analysed when the browser
  fetches it properly. **Clear results** resets this.
- Requests the extension makes itself are analysed once, where they are made,
  not a second time when they pass through the HTTP listener.
- **Databases › Download missing databases automatically** (on by default) can be
  turned off where the extension must contact nothing but the target.
- "Guess chunks" defaults off: it generates many 404s by design. Leave it off
  where a WAF or rate limiting would react.
- **Tools › Browser sync** opens the read-only loopback endpoint the browser
  extension pulls from (see *Burp findings in the browser*). It stays off until
  switched on, remembers its state and token across Burp restarts, and closes its
  port when the extension unloads.

## Operational caveats

- `--guess-chunks` is noisy. The manifest/service-worker route usually finds the
  same chunks quietly; prefer it on production targets.
- The Burp extension cannot decode Brotli, so it requests
  `Accept-Encoding: identity`. Gzip and deflate are decompressed transparently.
- PyInstaller one-file binaries unpack to `%TEMP%` and commonly trip Defender/EDR.
  Running `python jsinv.py` directly avoids it.
- Files larger than the scan window (`--scan-bytes`, 4 MB default) are cut short.
  That is reported every time - the CLI lists which files, the Burp extension
  logs each one, the browser extension shows it in the popup's errors. If you
  see it, raise the limit and run again; a truncated file is a file whose second
  half nobody looked at.
- A component can legitimately appear twice with different versions. That is not
  a bug in the report: concatenated vendor bundles really do ship two copies, and
  the older one is usually the vulnerable one.
- Only run this against systems you are authorised to test.


## Development

```bash
./check.sh            # macOS / Linux / Git Bash
.\check.ps1           # Windows PowerShell
```

Same checks, same order, same exit code either way; `check.sh` is what CI runs.
Add `--quick` (or `-Quick`) to skip the browser tests. Run it before every commit.

On Windows, use `python` rather than `python3` — that is what the python.org
installer puts on PATH. If PowerShell blocks the script:
`powershell -ExecutionPolicy Bypass -File .\check.ps1`.

`check.ps1` is the only file CI cannot execute, so `tests/ps_lint.py` checks it
for the handful of constructs that fail at *parse* time — a `;` inside a
parenthesised expression, an unterminated string, unbalanced braces. That is a
narrow check, not a parser: a clean result is not a guarantee, but a dirty one
is always real. If you have `pwsh`, the genuine check is better:

```powershell
pwsh -NoProfile -Command "[void][System.Management.Automation.Language.Parser]::ParseFile('check.ps1',[ref]$null,[ref]$e); $e"
```

**Changing detection.** Edit `jsinv_core.py` and nothing else — it is the single
source of truth. The CLI imports it directly; the browser extension's `rules.js` and
the Burp extension's `rules.json` are *generated* from it:

```bash
python3 gen_js_rules.py        # regenerate rules.js and rules.json
./check.sh                     # both engines must report the same number of checks
```

CI fails if either is stale. That guard exists because the one bug that cost
this project most was a hand-copied detector table drifting out of sync: the Burp
extension silently fell to 49 signatures against the CLI's 79 and under-reported
on live targets. Generated files are never edited by hand.

**Every fixed bug becomes a test.** `SELFTEST` in `jsinv_core.py` is a list of
regressions, not a style exercise — a false positive someone hit, a minified form
that stopped matching, a production build with its version tree-shaken away. Add
a case with the fix.

**Releasing.** Bump `VERSION` in `build_ext.py`, add a `CHANGELOG.md` entry, then:

```bash
./check.sh
git commit -am "release 2.2.0"
git tag v2.2.0 && git push && git push --tags
```

The release workflow rebuilds from the tag, re-runs the checks, refuses to
publish if the tag and `VERSION` disagree, and attaches the packages.

## Credits

- [retire.js](https://github.com/RetireJS/retire.js) — the vulnerability
  repository format this tool reads, and the project that established
  signature-based client-side library detection. Apache-2.0.
- [OSV.dev](https://osv.dev) — open vulnerability data, including the GitHub
  Advisory Database.
- [Snyk](https://security.snyk.io) — optional, through an export you generate
  with your own account.

The repository holds no vulnerability data. The Burp jar bundles, at build time, the
retire.js database (Apache-2.0) and an OSV snapshot of every npm security advisory (CC-BY 4.0) as offline
fallbacks; everything else is data you download yourself.

## Scope

This tool requests assets from whatever target you point it at, using your
session. **Only use it against systems you are authorised to test.**
