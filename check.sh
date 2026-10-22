#!/usr/bin/env bash
# check.sh - everything that must pass before a commit or a release.
#
# Run this after ANY change. It is the same script CI runs, so "it passed
# locally" and "it passed on GitHub" mean the same thing.
#
#   ./check.sh          full run (adds the browser end-to-end test if available)
#   ./check.sh --quick  skip the browser test
#
# The checks exist in this order on purpose: the drift guard comes early because
# a stale rules.js makes every later result meaningless.

set -uo pipefail
cd "$(dirname "$0")"

QUICK=0
[ "${1:-}" = "--quick" ] && QUICK=1

PASS=0
FAIL=0
step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
ok()   { printf '   \033[32mok\033[0m   %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf '   \033[31mFAIL\033[0m %s\n' "$1"; FAIL=$((FAIL+1)); }

step "1. Detection engine (Python)"
if python3 jsinv.py --selftest > /tmp/jsinv-py.log 2>&1; then
  ok "$(tail -1 /tmp/jsinv-py.log)"
else
  bad "python self-test"; tail -20 /tmp/jsinv-py.log
fi

step "2. Generated rules are in sync with the core"
# The whole project's worst bug class was a hand-copied detector table drifting
# out of sync. rules.js is generated; if regenerating changes it, someone edited
# the generated file or forgot to rebuild after touching jsinv_core.py.
cp jsinv-ext/rules.js /tmp/jsinv-rules-before.js
if python3 gen_js_rules.py > /tmp/jsinv-gen.log 2>&1; then
  if diff -q /tmp/jsinv-rules-before.js jsinv-ext/rules.js > /dev/null; then
    ok "rules.js matches jsinv_core.py"
  else
    bad "rules.js was STALE - it has now been regenerated; review and commit it"
    diff /tmp/jsinv-rules-before.js jsinv-ext/rules.js | head -20
  fi
else
  bad "gen_js_rules.py"; tail -20 /tmp/jsinv-gen.log
fi

step "3. Detection engine (JavaScript) - must match Python exactly"
if node jsinv-ext/selftest.js > /tmp/jsinv-js.log 2>&1; then
  ok "$(tail -1 /tmp/jsinv-js.log)"
else
  bad "javascript self-test"; tail -30 /tmp/jsinv-js.log
fi

step "4. Both engines agree on the same number of checks"
PY_N=$(grep -oE '^[0-9]+ passed' /tmp/jsinv-py.log | head -1 | cut -d' ' -f1)
JS_N=$(grep -oE '^[0-9]+ passed' /tmp/jsinv-js.log | head -1 | cut -d' ' -f1)
if [ -n "$PY_N" ] && [ "$PY_N" = "$JS_N" ]; then
  ok "both report $PY_N passing checks"
else
  bad "parity mismatch: python=$PY_N javascript=$JS_N"
fi

step "5. Extension portability lint and build"
if python3 build_ext.py > /tmp/jsinv-build.log 2>&1; then
  ok "$(grep -c 'KB' /tmp/jsinv-build.log) packages built, shared files identical"
  grep -E "background:|identical" /tmp/jsinv-build.log | sed 's/^/        /'
else
  bad "build_ext.py"; tail -25 /tmp/jsinv-build.log
fi

step "6. Python syntax (all targets, including the Jython extension)"
if python3 -m py_compile jsinv_core.py jsinv.py jsinv_burp.py gen_js_rules.py build_ext.py 2>/tmp/jsinv-pyc.log; then
  ok "all python files compile"
else
  bad "python compile"; cat /tmp/jsinv-pyc.log
fi
rm -rf __pycache__ 2>/dev/null || true

step "7. JavaScript parses"
JS_BAD=0
for f in jsinv-ext/*.js jsinv-collect.js; do
  node --input-type=module --eval "$(printf 'import %s from "node:util";' u 2>/dev/null)" >/dev/null 2>&1 || true
  if ! node --experimental-vm-modules -e "
    const fs=require('fs'),vm=require('vm');
    try { new vm.SourceTextModule(fs.readFileSync('$f','utf8'),{identifier:'$f'}); }
    catch(e){ console.error('$f: '+e.message); process.exit(1); }" 2>>/tmp/jsinv-jsparse.log; then
    JS_BAD=1
  fi
done
if [ "$JS_BAD" = "0" ]; then ok "all javascript parses"; else bad "javascript parse"; cat /tmp/jsinv-jsparse.log; fi

if [ "$QUICK" = "0" ]; then
  step "8. Browser end-to-end (Chromium)"
  if node -e "require('playwright')" 2>/dev/null || node -e "require('$HOME/.npm-global/lib/node_modules/playwright')" 2>/dev/null; then
    if command -v xvfb-run > /dev/null; then
      if xvfb-run -a node tests/e2e.mjs > /tmp/jsinv-e2e.log 2>&1; then
        ok "$(grep -E 'CHECKS? PASSED|checks passed' /tmp/jsinv-e2e.log | tail -1)"
      else
        bad "browser end-to-end"; tail -30 /tmp/jsinv-e2e.log
      fi
    else
      printf '   \033[33mskip\033[0m xvfb-run not installed (apt install xvfb)\n'
    fi
  else
    printf '   \033[33mskip\033[0m playwright not installed (npm i -D playwright && npx playwright install chromium)\n'
  fi
fi

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
