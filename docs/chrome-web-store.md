# Submitting jsinv to the Chrome Web Store

Upload `jsinv-chrome-<version>.zip`: the `extension/chromium` folder zipped, with
`manifest.json` at the top of the zip. The same package works in the Microsoft Edge
Add-ons store.

The Chrome Web Store has no source-code upload: the package is reviewed as it is.
Nothing in it is minified. `rules.js` is generated data (detection regexes) and is
readable as shipped.

## Store listing tab

- **Description** (paste):

  jsinv lists the JavaScript libraries a website uses, with their versions and known
  vulnerabilities, for penetration testers and security reviewers.

  • Finds libraries in minified production bundles, webpack chunks and sourcemaps,
    not only in license banners, and reads versions from the live page.
  • Matches them against retire.js and OSV (GitHub advisories), with severity, CVE,
    fixed version and the exact file and line as evidence.
  • Exports CSV, Markdown and JSON for reports, and a CycloneDX SBOM.
  • In-scope only: scans only the hosts in your engagement scope.
  • Optional Burp Suite sync, with the jsinv Burp extension.

  Everything is analysed on your computer. jsinv downloads the retire.js and OSV
  databases from their publishers and re-requests the scripts of the page you are
  inspecting. Nothing about you or your browsing is sent anywhere. No analytics.

  Use it only on sites you are authorised to test.

- **Category:** Developer Tools. **Language:** English.
- **Store icon:** `store-icon-128.png`.
- **Screenshots** (up to 5, 1280×800): `1-inventory-by-severity.png`,
  `2-advisories-and-fixed-versions.png`, `3-deep-scan-and-in-scope-only.png`,
  `4-export-reports.png`, `5-vulnerability-databases.png`.
- **Small promo tile:** `promo-small-440x280.png`.
  **Marquee promo tile:** `promo-marquee-1400x560.png`.
- **Homepage URL:** https://github.com/Vraj-Bharambe/jsinv
- **Support URL:** https://github.com/Vraj-Bharambe/jsinv/issues

## Privacy practices tab

**Single purpose** (paste):

Inventory the JavaScript libraries a website uses, with their versions, and show
the known vulnerabilities for them, for authorised security testing.

**Permission justifications** (one field each):

- **storage:** Saves the user's settings, the per-tab findings while the browser is
  open, and the state of the optional Burp Suite pairing.
- **unlimitedStorage:** The OSV vulnerability database the extension downloads is
  tens of megabytes, more than the default storage quota.
- **webRequest:** Observes, without blocking or modifying anything, which scripts
  and redirects a page loads, so those files can be analysed.
- **webNavigation:** Resets a tab's findings when the tab navigates to a new page.
- **tabs:** Reads the current tab's URL so the panel can show that page's findings
  and apply the user's in-scope host list.
- **downloads:** Saves the CSV, Markdown, JSON and SBOM reports when the user presses
  Export.
- **alarms:** Runs the optional Burp Suite sync once a minute while it is turned on.
- **Host permission (`<all_urls>`):** The extension is used on whichever site the
  tester is assessing, which cannot be known in advance. It reads the scripts each
  page loads and the version properties libraries expose in the page (content
  script `collector.js`), and re-requests those scripts to analyse them. The user
  can restrict it to their engagement's hosts with In-scope only.

**Remote code:** No, I am not using remote code. (The downloaded databases are
data: version ranges and detection patterns. Nothing in them is executed.)

**Data usage**, tick exactly these:

- **Website content:** yes. Scripts and sourcemaps of the inspected page are read
  and analysed locally.
- **Web history:** yes. The URLs of inspected pages and files are kept locally as
  evidence in the per-tab findings.
- Everything else (personally identifiable information, health, financial,
  authentication, personal communications, location, user activity): no.

**Certifications:** tick all three (not sold to third parties; not used or
transferred for purposes unrelated to the single purpose; not used to determine
creditworthiness or for lending).

**Privacy policy URL:** https://github.com/Vraj-Bharambe/jsinv/blob/main/PRIVACY.md

## Test instructions (paste for the reviewer)

No account or login is needed. Open any site that loads jQuery, then click the jsinv
toolbar button. On first start the extension downloads the retire.js and OSV
databases (Settings shows progress, about a minute). The panel then lists each
library with its version, severity and CVEs; click a row for the advisories and
the file and line where it was found. Settings > Run self-test runs the
detection checks.

## Distribution tab

Visibility: Public. Regions: all.
