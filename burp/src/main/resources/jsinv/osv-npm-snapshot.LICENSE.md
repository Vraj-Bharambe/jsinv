# OSV npm snapshot

`osv-npm-snapshot.json` (bundled in the jar at build time, never committed) holds
every npm security advisory in the OSV.dev data at build time, cut to the fields this
extension matches on. Malicious-package reports (MAL-*) are left out: they name no
library a site serves.

Source: https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip

OSV.dev data is available under the Creative Commons Attribution 4.0 International
licence (https://creativecommons.org/licenses/by/4.0/). The npm advisories largely
come from the GitHub Advisory Database (https://github.com/advisories), also
CC-BY 4.0. Records were shortened (summaries cut to 240 characters, unused fields
dropped); no other changes were made.
