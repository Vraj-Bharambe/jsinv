<div align="center">

<img src="docs/logo/logo-512.png" width="88" alt="jsinv logo">

# jsinv

**Every JavaScript library on a web app, its exact version, and the CVEs that apply.**<br>
In your browser, in Burp Suite, or from the command line, all driven by one detection engine.

[![Release](https://img.shields.io/github/v/release/Vraj-Bharambe/jsinv?label=release&color=FFC83D)](https://github.com/Vraj-Bharambe/jsinv/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Vraj-Bharambe/jsinv/ci.yml?branch=main&label=CI)](https://github.com/Vraj-Bharambe/jsinv/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/Vraj-Bharambe/jsinv?color=5ea2ff)](LICENSE)

**[⬇ Download the Burp Suite Professional extension (jsinv-montoya.jar)](https://github.com/Vraj-Bharambe/jsinv/releases/latest/download/jsinv-montoya.jar)**<br>
In Burp: **Extensions › Installed › Add**, *Extension type* **Java**, choose the jar. [Setup and other builds](#burp-suite-extension)

<img src="docs/screenshots/burp-tab.png" width="760" alt="The jsinv tab in Burp Suite: severity count cards, the active scan row, findings sorted by severity with their CVEs, and the evidence for the selected component">

</div>

## Highlights

- **Finds what scanners miss.** Lazily loaded chunks, sourcemap contents, service-worker
  precache lists, and versions that exist only at runtime.
- **Burp and browser, one inventory.** Findings from Burp, including files only an active
  scan reached, appear beside the page you are on, tagged **Burp**, and stay until you
  clear them.
- **Advisories in one click, in the browser and in Burp.** Downloads and loads the
  latest retire.js and OSV data, and re-scores everything already found. A fresh
  install fetches both by itself, so CVEs show up from the first finding.
- **Built for triage and reporting.** Severity first, CVEs with the fixed-in version, the
  evidence for every file, and Markdown, CSV or JSON export. An SBOM export
  (CycloneDX) feeds Dependency-Track and similar tools.
- **Safe on engagements.** Scope-aware, the active scan sends GET requests only, and there
  is no telemetry: findings stay on your machine.

## Browser extension

Chrome, Edge, Brave, Firefox and Zen. The panel runs left to right in the order you
work: **1 Databases → 2 Scan → 3 Burp → 4 Export**. Click a severity tile to show only
that severity.

<img src="docs/screenshots/browser-panel.png" width="760" alt="The jsinv browser panel: four workflow steps, a severity summary, and vulnerable components with their CVEs">

Click a component to open it and see each advisory with its severity, CVE and fixed-in version.

<img src="docs/screenshots/browser-detail.png" width="760" alt="A component opened in the panel, showing each advisory with its severity, CVE and fixed-in version">

## Burp Suite extension

Passive over all proxy traffic, plus an active pass that re-walks a host with your live
session, hunting manifests, service workers, sourcemaps and lazy chunks. Findings land in
its own tab and in Burp's Issues. **Tools › Browser sync** shares them with the browser
extension.

## Install

Download from the [latest release](https://github.com/Vraj-Bharambe/jsinv/releases/latest),
or `git clone` this repo: the browser extension is in it ready to load, no build step.

### Browser extension

| Browser | From a clone | From the release |
|---|---|---|
| Chrome, Edge, Brave | `chrome://extensions` › Developer mode › **Load unpacked** › the `extension/chromium` folder | Unzip `jsinv-chromium.zip` and load that folder the same way |
| Firefox 140+, Zen (desktop) | `about:debugging#/runtime/this-firefox` › **Load Temporary Add-on** › `extension/firefox/manifest.json` (removed when the browser restarts) | **Permanent:** open `jsinv-firefox-signed.xpi` in Firefox › **Add** |

**Keeping it in Firefox.** Release Firefox only keeps add-ons signed by Mozilla. The
release workflow signs one, unlisted (nothing is published on addons.mozilla.org),
once the repository has two secrets:

1. Sign in at [addons.mozilla.org](https://addons.mozilla.org/developers/), accept the
   distribution agreement, and open **Tools › Manage API Keys** to generate a JWT issuer
   and secret.
2. In GitHub: **Settings › Secrets and variables › Actions** › add `AMO_JWT_ISSUER` and
   `AMO_JWT_SECRET`.
3. Tag a release. It now carries `jsinv-firefox-signed.xpi`.

Without signing, Firefox Developer Edition, Nightly or ESR can keep the unsigned
`jsinv-firefox.xpi`: set `xpinstall.signatures.required` to `false` in `about:config`,
then open the file. Chrome's **Load unpacked** already survives restarts.

### Burp Suite extension

**Supported: Burp Suite Professional only.** The Java build reports through Burp's
scanner and crawls hosts for scripts, both Professional features, so in Community
Edition it loads nothing and says so in its output. Burp Suite DAST is not supported
(the extension has a Swing tab).

Get `jsinv-montoya.jar` from the [latest release](https://github.com/Vraj-Bharambe/jsinv/releases/latest),
or run `cd burp && ./gradlew jar` in a clone. In Burp: **Extensions › Installed › Add**,
*Extension type* **Java**, choose the jar. A **JS Components** tab appears.

<details><summary>Prefer Python? There is a Jython build too</summary>

It has the same detection, tab, active scan, exports and browser sync. It is slower,
carries no offline databases, and adds its issues directly instead of through Burp's
passive scanner. Load one build, not both.

1. Get the [Jython 2.7.4 standalone jar](https://repo1.maven.org/maven2/org/python/jython-standalone/2.7.4/jython-standalone-2.7.4.jar)
   and select it under **Settings › Extensions › Python environment**.
2. Keep `jsinv_burp.py` and `jsinv_core.py` from this repository in one folder.
3. **Extensions › Installed › Add**, *Extension type* **Python**, choose `jsinv_burp.py`.

</details>

Then, in either build:

1. **CVE mapping is automatic.** On first load the extension downloads the retire.js
   and OSV databases into `~/.jsinv` and loads them; the Log tab shows the progress
   (the OSV archive is about 220 MB). After that they load from disk on every start.
   **Databases › Update databases** downloads fresh copies whenever you want.
   Offline, or must not contact anything but the target? Untick **Databases ›
   Download missing databases automatically** and use **Databases › Load…** with
   files you copied over yourself. The jar carries a copy of the retire.js database
   and an OSV snapshot (every npm security advisory, about 8,000) from
   its release, used until newer copies are downloaded or loaded, so even an offline
   machine gets CVEs from both.
2. **Check it.** **Tools › Self-test** must pass. Then browse through the proxy, or use
   **Import › Proxy history** to analyse what Burp already captured. In Professional,
   vulnerable libraries are reported by Burp's passive scanner, so they appear in the
   Dashboard and Target › Issues like any other scanner finding.
3. **Optional: send findings to the browser.** **Tools › Browser sync**, then
   **Tools › Copy browser pairing code**, and paste the code into the browser
   extension's Settings under **Burp connection**.

### Command line

Python 3, no dependencies. It is in `jsinv-cli.zip` too.

```bash
python3 jsinv.py --selftest                       # every check should pass
python3 jsinv.py -u https://app.target.tld/ --md report.md
```

## Learn more

- [Full guide](docs/GUIDE.md): workflows, scope, redirects, databases and severity, CLI options
- [Changelog](CHANGELOG.md)
- Licensed under [MIT](LICENSE). Vulnerability data comes from
  [retire.js](https://github.com/RetireJS/retire.js) and [OSV.dev](https://osv.dev).
