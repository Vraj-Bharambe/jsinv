# jsinv privacy policy

Applies to the jsinv browser extension for Chrome, Edge and Firefox, and to the
jsinv Burp Suite extensions and command-line tool. Last updated 17 December 2026.

**In short:** jsinv analyses the websites you choose to inspect entirely on your
own computer. It sends nothing about you or your browsing to the developer or to
anyone else. There is no analytics, telemetry, advertising or account.

## What the extension reads

To list the JavaScript libraries a website uses, the extension reads:

- the scripts, sourcemaps and stylesheets the page loads, which it re-requests
  from the website being inspected (by default only from the page's own origin;
  Settings can allow more hosts);
- version properties the libraries expose in the page, such as `jQuery.fn.jquery`;
- the addresses (URLs) of the pages and files it inspects.

This content is analysed on your computer to work out library names, versions and
where they were found.

## What it stores, and where

Everything stays in your browser's storage on your computer:

- **Findings for each open tab** (library, version, file URL, line, a short code
  excerpt as evidence): kept in session storage and cleared when the browser closes.
- **Vulnerability databases** downloaded from retire.js and OSV: kept until you
  remove them in Settings.
- **Your settings**, including the optional Burp pairing code.
- **Findings received from your own Burp Suite**, if you turn on Burp sync: kept
  until you clear them.

Reports (CSV, Markdown, JSON, SBOM) are saved only when you press Export, to a location
you choose.

## Network requests

- **Vulnerability databases:** downloaded from the retire.js repository on GitHub
  (raw.githubusercontent.com) and from OSV (osv-vulnerabilities.storage.googleapis.com).
  These are plain file downloads. They carry no information about you or the sites
  you inspect. You can turn automatic downloads off.
- **The website you are inspecting:** jsinv re-requests files that the page itself
  loaded, so it can read their contents.
- **Burp Suite (optional, off by default):** when you pair jsinv with your own Burp
  Suite (by default at 127.0.0.1), it fetches findings from Burp. The request carries
  only the pairing token; nothing from your browser is sent to Burp.

No data is sent to the developer of jsinv.

## What is never done

The data jsinv handles is used only to show you the libraries a site uses and their
known vulnerabilities. It is not sold, not shared with third parties, not used for
advertising, and not used to determine creditworthiness or for lending purposes.
Nobody, including the developer, can read it.

## Your control

Remove the extension, or use Settings > Remove for each database, to delete
everything it stored. Closing the browser clears the per-tab findings.

## Contact

Questions about this policy: open an issue at
https://github.com/Vraj-Bharambe/jsinv/issues
