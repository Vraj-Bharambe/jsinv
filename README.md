<div align="center">

<img src="docs/logo/logo-512.png" width="88" alt="jsinv logo">

# jsinv

**Every JavaScript library on a web app, its exact version, and the CVEs that apply.**<br>
In your browser, in Burp Suite, or from the command line, all driven by one detection engine.

[![Release](https://img.shields.io/github/v/release/Vraj-Bharambe/jsinv?label=release&color=FFC83D)](https://github.com/Vraj-Bharambe/jsinv/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/Vraj-Bharambe/jsinv/ci.yml?branch=main&label=CI)](https://github.com/Vraj-Bharambe/jsinv/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/github/license/Vraj-Bharambe/jsinv?color=5ea2ff)](LICENSE)

<img src="docs/screenshots/browser-panel.png" width="760" alt="The jsinv browser panel: four workflow steps, a severity summary, and vulnerable components with their CVEs">

</div>

## Highlights

- **Finds what scanners miss.** Lazily loaded chunks, sourcemap contents, service-worker
  precache lists, and versions that exist only at runtime.
- **Burp and browser, one inventory.** Findings from Burp, including files only an active
  scan reached, appear beside the page you are on, tagged **Burp**, and stay until you
  clear them.
- **Advisories in one click.** Downloads and loads the latest retire.js and OSV data,
  re-scores everything already found, and shows when it last updated.
- **Built for triage and reporting.** Severity first, CVEs with the fixed-in version, the
  evidence for every file, and Markdown, CSV or JSON export.
- **Safe on engagements.** Scope-aware, the active scan sends GET requests only, and there
  is no telemetry: findings stay on your machine.

## Browser extension

<img src="docs/screenshots/browser-detail.png" width="760" alt="A component opened in the panel, showing each advisory with its severity, CVE and fixed-in version">

Chrome, Edge, Brave, Firefox and Zen. The panel runs left to right in the order you
work: **1 Databases → 2 Scan → 3 Burp → 4 Export**. Click a severity tile to show only
that severity.

## Burp Suite extension

<img src="docs/screenshots/burp-tab.png" width="100%" alt="The jsinv tab in Burp Suite: capture switches, menus, the active scan row, and findings sorted by severity">

Passive over all proxy traffic, plus an active pass that re-walks a host with your live
session, hunting manifests, service workers, sourcemaps and lazy chunks. Findings land in
its own tab and in Burp's Issues. **Tools › Browser sync** shares them with the browser
extension.

## Install

Download from the [latest release](https://github.com/Vraj-Bharambe/jsinv/releases/latest):

| File | For | How |
|---|---|---|
| `jsinv-chromium.zip` | Chrome, Edge, Brave | Unzip, open `chrome://extensions`, turn on Developer mode, **Load unpacked** |
| `jsinv-firefox.xpi` | Firefox, Zen | `about:debugging#/runtime/this-firefox`, **Load Temporary Add-on** |
| `jsinv-cli.zip` | Burp Suite and the CLI | **Burp:** Extensions › Add › Python › `jsinv_burp.py`, with `jsinv_core.py` beside it (needs Jython 2.7 set in Burp). **CLI:** Python 3, no dependencies |

```bash
python3 jsinv.py --selftest                       # 66 checks, all should pass
python3 jsinv.py -u https://app.target.tld/ --md report.md
```

## Learn more

- [Full guide](docs/GUIDE.md): workflows, scope, redirects, databases and severity, CLI options
- [Changelog](CHANGELOG.md)
- Licensed under [MIT](LICENSE). Vulnerability data comes from
  [retire.js](https://github.com/RetireJS/retire.js) and [OSV.dev](https://osv.dev).
