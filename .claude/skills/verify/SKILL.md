---
name: verify
description: Run jsinv's three front-ends (CLI, browser extension, Burp jar) against a local fixture to see a change working.
---

# Verifying jsinv at its real surfaces

**Fixture.** Real library builds from npm make a better target than hand-written strings:
`npm pack jquery@1.12.4 lodash@4.17.15 angular@1.7.9 bootstrap@3.3.7 moment@2.24.0`, copy the
dist files into a folder with an `index.html` that loads some of them, a linked `page2.html`
for another, and an `sw.js` precache list for a lazy one. Serve it with a tiny
`http.server` on `127.0.0.1` that logs method and path, so you can see what jsinv requested.

**Databases.** retire.js: `raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json`.
OSV: `osv-vulnerabilities.storage.googleapis.com/npm/all.zip` (about 220 MB).

**CLI.** `python3 jsinv.py -u http://127.0.0.1:PORT/ --retire-db repo.json --osv all.zip --md r.md --json r.json --csv r.csv`.
Loading OSV adds about 11 s. Exit 3 means the target never answered; exit 2 means bad input.

**Browser extension.** Playwright, headed under `xvfb-run -a`, `launchPersistentContext` with
`--load-extension=extension/chromium`. In a cloud box add `--proxy-server=$HTTPS_PROXY
--proxy-bypass-list=127.0.0.1 --ignore-certificate-errors` so the automatic database download works
(it takes about 5 minutes). Wait on `chrome.runtime.sendMessage({type:'dbInfo'})` from an
extension page until `job.running` is false. Open the target page, then `popup.html` in another
tab: it shows the last real tab. Menus open from `[data-menu=scanMenu]` and `[data-menu=exportMenu]`.
Playwright saves downloads under UUID names, so check the content, not the file name.

**Firefox.** `node tests/firefox-redirect.mjs` drives the Firefox build through geckodriver; set
`FIREFOX` and `GECKODRIVER` if they are not on PATH. In a cloud box that cannot reach Mozilla, the
conda-forge `firefox` and `geckodriver` packages work: unpack them, run `bin/FirefoxApp/firefox`, and
set `LD_LIBRARY_PATH` to that `FirefoxApp` folder.

**Burp.** `cd burp && ./gradlew jar` builds `build/libs/jsinv-montoya.jar`. The tab needs Burp Suite
Professional, which a cloud box can't get, so the Burp UI has to be checked on a machine with Burp.
`java -cp jsinv-montoya.jar jsinv.engine.ParityCli` (JSON on stdin) runs the Java engine alone.
