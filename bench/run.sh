#!/usr/bin/env bash
# Reproduce the retire.js vs jsinv benchmark (see README.md). Needs node, npm, python3.
#   bench/run.sh [workdir]     default workdir: ./bench-work
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; JSINV="$HERE/../jsinv.py"
W="${1:-bench-work}"; mkdir -p "$W" && cd "$W"; W="$(pwd)"
[ -d tools ] || { mkdir tools; (cd tools && npm init -y >/dev/null && npm i -s retire terser); }
R=tools/node_modules/.bin/retire; T=tools/node_modules/.bin/terser
[ -f jsrepository-v4.json ] || curl -sO https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json
[ -f jsrepository-v2.json ] || curl -sO https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v2.json
[ -f all.zip ] || curl -sO https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip

# corpus: plain (as shipped), min (terser, no comments), chunk (min wrapped as a webpack chunk, hashed name)
mkdir -p pkgs corpus/plain corpus/min corpus/chunk out empty
while read -r spec path; do
  d=$(echo "$spec" | tr '/@' '__')
  [ -d "pkgs/$d" ] || { mkdir "pkgs/$d"; (cd "pkgs/$d" && npm pack -s "$spec" >/dev/null && tar xzf ./*.tgz 2>/dev/null); }
  [ -f "pkgs/$d/package/$path" ] && cp "pkgs/$d/package/$path" "corpus/plain/$d.js" || echo "skip $spec (no $path)"
done < "$HERE/list.txt"
i=100; : > chunkmap.txt
for f in corpus/plain/*.js; do
  b=$(basename "$f"); "$T" "$f" -c -m --comments false -o "corpus/min/$b"
  i=$((i+1)); h=$(echo "$b" | md5sum | cut -c1-5)
  { printf '"use strict";(self.webpackChunkapp=self.webpackChunkapp||[]).push([[%d],{%d:function(e,t,n){' $i $((i*37)); cat "corpus/min/$b"; printf '\n}}]);\n'; } > "corpus/chunk/$i.$h.js"
  echo "$i.$h.js ${b%.js}" >> chunkmap.txt
done

t() { local s e; s=$(date +%s.%N); "$@" >/dev/null 2>&1 || true; e=$(date +%s.%N); echo "$e - $s" | bc; }
for c in plain min chunk; do
  echo "$c: retire $(t $R -v -c --path corpus/$c --jsrepo jsrepository-v4.json --outputformat json --outputpath out/retire-$c-std.json)s" \
       "retire --deep $(t $R -v --deep -c --path corpus/$c --jsrepo jsrepository-v4.json --outputformat json --outputpath out/retire-$c-deep.json)s"
  # run from an empty folder so jsinv can't pick up a DB lying in the cwd
  (cd empty
   echo "$c: jsinv own $(t python3 "$JSINV" -d ../corpus/$c --json ../out/jsinv-$c-nodb.json)s" \
        "jsinv +retire $(t python3 "$JSINV" -d ../corpus/$c --retire-db ../jsrepository-v2.json --json ../out/jsinv-$c-retire.json)s" \
        "jsinv +retire+osv $(t python3 "$JSINV" -d ../corpus/$c --retire-db ../jsrepository-v2.json --osv ../all.zip --json ../out/jsinv-$c-full.json)s")
done
python3 "$HERE/score.py"

# small site: copy the fixture, fill in its scripts from the minified corpus
rm -rf site && cp -r "$HERE/site" site && mkdir -p site/static/js
w() { printf '(self.webpackChunkapp=self.webpackChunkapp||[]).push([[%s],{%s:function(e,t,n){' "$2" "$3"; cat "$1"; printf '\n}}]);\n'; }
w corpus/min/jquery_3.4.1.js 179 4012 > site/static/js/main.3f2a91.js
w corpus/min/dompurify_2.0.7.js 742 8812 > site/static/js/742.a91c3e.js
w corpus/min/handlebars_4.0.11.js 311 5120 > site/static/js/account.77be.js
cp corpus/min/moment_2.24.0.js site/static/js/vendor.c81d.js
python3 -m http.server 8765 --bind 127.0.0.1 -d site > site.log 2>&1 & SRV=$!; sleep 1
(cd empty && python3 "$JSINV" -u http://127.0.0.1:8765/ --retire-db ../jsrepository-v2.json --osv ../all.zip --json ../out/site-jsinv.json | tail -4)
kill $SRV
python3 -c "import json;[print(' ',c['component'],c['version'],len(c['vulnerabilities']),'advisories') for c in json.load(open('out/site-jsinv.json'))['components'] if c['vulnerabilities']]"
echo "Passive view: serve site/ again, run 'node $HERE/browse.js' (needs playwright), copy the .js files"
echo "the server log shows into a folder and run retire --deep on it."
