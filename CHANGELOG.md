# Changelog

Notable changes per release. Dates are the tag date.

## [Unreleased]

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
