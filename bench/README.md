# Benchmark: jsinv vs retire.js

Run on 19 December 2026. Reproduce it with `bench/run.sh` (needs node, npm, python3 and about 250 MB for the OSV dump).

## Setup
- **retire.js CLI 6.1.3** (latest on npm that day) with `jsrepository-v4.json` from retire.js master. Default mode and `--deep`.
- **jsinv** CLI from this repo, with retire.js's `jsrepository-v2.json` and OSV's npm `all.zip` (237,847 records) of the same day. Run from an empty folder so it can't pick up a DB by itself.
- **Corpus:** 48 vulnerable builds of 37 libraries from their official npm tarballs (`list.txt`), in three forms:
  - **unminified**, as shipped;
  - **minified** with `terser -c -m --comments false`;
  - **webpack chunk**: the minified file wrapped as `self.webpackChunkapp.push([[id],{n:function(e,t,n){…}}])` and renamed to a hash-style name like `742.a91c3e.js`, so the filename gives nothing away.
- **Scoring** (`score.py`): a file counts as found only when the tool names the right library **and** the exact version at that file. CVE counts are unique CVE ids on files both tools found.
- One 4-core cloud container. Times are wall clock.

## Libraries found with the right version (of 48)

| Form | retire.js | retire.js `--deep` | jsinv, own engine | jsinv + retire.js rules |
|---|---|---|---|---|
| Unminified | 40 | 41 | 39 | **43** |
| Minified | 16 | **28** | 19 | 26 |
| Webpack chunk | 16 | **28** | 19 | 26 |

- **Unminified:** jsinv found everything retire.js `--deep` found, plus Highcharts 7.0.0 and Moment 2.24.0.
- **Minified:** retire.js `--deep` found Bootstrap 4.3.0, Vue 2.5.16 and Vue 2.6.10, which jsinv missed (it reports Vue without a version). jsinv found MathJax 2.7.0, which retire.js missed. jsinv reads the v2 repository, which has no `ast` rules; that is the likely gap.
- Neither tool found these once minified: Axios, Backbone, Chart.js, d3, Dojo, jQuery Validation, JSZip, Knockout, markdown-it, marked, Preact, protobuf.js, Quill, React (core), Select2, Svelte, Swiper, Underscore.

## Advisories on the same libraries

| Form | Found by both | retire.js `--deep` CVEs | jsinv + retire.js + OSV CVEs | Only jsinv | Only retire.js |
|---|---|---|---|---|---|
| Unminified | 41 | 255 | **272** | 17 | 0 |
| Minified / chunk | 25 | 174 | **190** | 16 | 0 |

retire.js 6 has `--includeOsv`, which queries api.osv.dev and deps.dev while it scans. The test machine couldn't reach those, so retire.js ran with its own data only.

## Time (seconds, three runs on the same machine and day)

| Form | retire.js | retire.js `--deep` | jsinv + retire.js rules | jsinv + retire.js + OSV |
|---|---|---|---|---|
| Unminified, 17 MB | 3.1 | 19.0 / 19.7 / 21.9 | 47.6 / 39.2 / 49.8 | 49.9 / 56.7 |
| Minified, 5.4 MB | 0.8 | 15.7 / 17.1 / 16.2 | 14.0 / 12.4 / 12.4 | 24.2 / 26.1 |
| Webpack chunk, 5.4 MB | 0.9 | 20.3 / 17.4 / 18.4 | 12.2 / 12.0 / 12.3 | 25.1 / 25.8 |

On minified code jsinv is 20-35% faster than retire.js `--deep`. On unminified code it is about twice as slow. Loading the OSV dump adds about 12 s to a CLI run; the browser and Burp builds load it once.

## One small site

`site/` is shaped like a React app. On the home page, `main.3f2a91.js` holds jQuery 3.4.1 as a webpack chunk. `sw.js` precaches Moment 2.24.0. `742.a91c3e.js` holds DOMPurify 2.0.7, loads only on a button click, and is listed in `asset-manifest.json`. `/account.html`, linked from the home page, loads Handlebars 4.0.11. There is also a `/logout` link.

- **Passive view.** Headless Chromium opened `/` (`browse.js`). The server log shows what a proxy would see: `/`, `main.3f2a91.js`, `sw.js` and Moment's file. retire.js `--deep` on those files found **2 libraries with 4 advisories** (jQuery, Moment).
- **jsinv, given `/` only:** **4 libraries with 61 advisories** (DOMPurify 33, Handlebars 23, jQuery 3, Moment 2). It made 27 GET requests and never requested `/logout`, in 13 s.

This fixture was built to show how the discovery works. It is not a hit rate on real targets.

## Caveats
- 48 files is a small corpus. Running terser on a UMD build is close to a real production webpack build, but not the same.
- A version is not a vulnerability: check that the vulnerable code is reachable before you report it.
