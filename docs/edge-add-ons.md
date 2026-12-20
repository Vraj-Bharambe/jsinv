# Submitting jsinv to Microsoft Edge Add-ons

Edge is Chromium, so the Chrome build is the Edge package. No code or manifest
change is needed: Manifest V3, a module service worker, `world: "MAIN"` content
scripts (Edge 111+, matching `minimum_chrome_version`), and only APIs Edge has
(`storage`, `tabs`, `webRequest` observe-only, `webNavigation`, `downloads`,
`alarms`, `action`, `permissions`). `platform.js` already falls back to `chrome.*`.

Requirements below are from Microsoft's "Publish a Microsoft Edge extension" and
"Register as a Microsoft Edge extension developer" pages (learn.microsoft.com),
checked December 2026.

## Account

Partner Center, Microsoft Edge program. No fee. Individual account (shorter
verification). Needs a personal Microsoft account (Outlook/Live/Hotmail) or a
GitHub sign-in that creates one; work or school accounts are not accepted.

## Package

Upload `jsinv-edge-<version>.zip`: the `extension/chromium` folder zipped with
`manifest.json` at the top of the zip:

    cd extension/chromium && zip -qrX ../../jsinv-edge-3.0.5.zip .

Run `./check.sh` first. The name and short description come from the manifest, so
changing them means uploading a new package.

## Availability

Visibility: Public. Markets: all.

## Properties

- **Category:** Developer tools
- **Website:** https://github.com/Vraj-Bharambe/jsinv
- **Support contact:** https://github.com/Vraj-Bharambe/jsinv/issues
- **Mature content:** no

## Privacy

- **Privacy policy URL:** https://github.com/Vraj-Bharambe/jsinv/blob/main/PRIVACY.md
  (already names Edge).
- **Single purpose** (paste):

  Inventory the JavaScript libraries a website uses, with their versions, and show
  the known vulnerabilities for them, for authorised security testing.

- **Permission justifications** (one per permission):
  - **storage:** Saves the user's settings, the per-tab findings while the browser
    is open, and the state of the optional Burp Suite pairing.
  - **unlimitedStorage:** The OSV vulnerability database the extension downloads is
    tens of megabytes, more than the default storage quota.
  - **webRequest:** Observes, without blocking or modifying anything, which scripts
    and redirects a page loads, so those files can be analysed.
  - **webNavigation:** Resets a tab's findings when the tab navigates to a new page.
  - **tabs:** Reads the current tab's URL so the panel can show that page's findings
    and apply the user's in-scope host list.
  - **downloads:** Saves the CSV, Markdown and JSON reports when the user presses
    Export.
  - **alarms:** Runs the optional Burp Suite sync once a minute while it is on.
  - **Host permission (`<all_urls>`):** The extension is used on whichever site the
    tester is assessing, which cannot be known in advance. It reads the scripts each
    page loads and the version properties libraries expose in the page (content
    script `collector.js`), and re-requests those scripts to analyse them. The user
    can restrict it to their engagement's hosts with In-scope only.
- **Remote code:** No. The downloaded retire.js and OSV databases are data (version
  ranges and detection patterns); nothing in them is executed.
- **Data usage:** Website content (scripts and sourcemaps of the inspected page,
  analysed locally) and web history (URLs of inspected pages kept locally as
  evidence). Nothing else. Tick the certification boxes; they match PRIVACY.md.

## Store listing (English)

- **Name / short description:** from the manifest.
- **Description** (250 to 10,000 characters; this is about 800, paste):

  jsinv lists the JavaScript libraries a website uses, with their versions and known
  vulnerabilities, for penetration testers and security reviewers.

  • Finds libraries in minified production bundles, webpack chunks and sourcemaps,
    not only in license banners, and reads versions from the live page.
  • Matches them against retire.js and OSV (GitHub advisories), with severity, CVE,
    fixed version and the exact file and line as evidence.
  • Exports CSV, Markdown and JSON for reports.
  • In-scope only: scans only the hosts in your engagement scope.
  • Optional Burp Suite sync, with the jsinv Burp extension.

  Everything is analysed on your computer. jsinv downloads the retire.js and OSV
  databases from their publishers and re-requests the scripts of the page you are
  inspecting. Nothing about you or your browsing is sent anywhere. No analytics.

  Use it only on sites you are authorised to test.

- **Extension logo** (required, 1:1, 300×300 recommended, 128 minimum):
  `store/edge/logo-300x300.png`
- **Screenshots** (optional, up to 6, 640×480 or 1280×800):
  `store/edge/screenshots/1-inventory-by-severity-1280x800.png`,
  `store/edge/screenshots/2-advisories-and-fixed-versions-1280x800.png`
  (the README screenshots, padded to 1280×800).
- **Small promotional tile** (optional, 440×280): `store/edge/promo-small-440x280.png`
- **Large promotional tile** (optional, 1400×560 PNG): `store/edge/promo-large-1400x560.png`
- **Search terms** (max 7 terms, 21 words, 30 characters each):
  `retire.js`, `vulnerable javascript libraries`, `CVE scanner`, `penetration testing`,
  `security testing`, `sourcemap`, `burp suite`

## Notes for certification (paste)

No account or login is needed. Open any site that loads jQuery, then click the jsinv
toolbar button. On first start the extension downloads the retire.js and OSV
databases (Settings shows progress, about a minute). The panel then lists each
library with its version, severity and CVEs; click a row for the advisories and the
file and line where it was found. Settings > Run self-test runs the detection checks.

Certification takes up to seven business days.
