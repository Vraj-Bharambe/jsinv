# Changelog

Notable changes per release. Dates are the tag date.

## [Unreleased]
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
