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
if python3 jsinv.py --selftest > /tmp/jsinv-py.log 2>&1 \
   && grep -qE '^[0-9]+ passed' /tmp/jsinv-py.log; then
  ok "$(grep -E '^[0-9]+ passed' /tmp/jsinv-py.log | tail -1)"
else
  bad "python self-test"; tail -20 /tmp/jsinv-py.log
fi

step "2. Generated rules are in sync with the core"
# The whole project's worst bug class was a hand-copied detector table drifting
# out of sync. rules.js is generated; if regenerating changes it, someone edited
# the generated file or forgot to rebuild after touching jsinv_core.py.
cp jsinv-ext/rules.js /tmp/jsinv-rules-before.js
cp burp/src/main/resources/jsinv/rules.json /tmp/jsinv-rules-before.json
if python3 gen_js_rules.py > /tmp/jsinv-gen.log 2>&1; then
  if diff -q /tmp/jsinv-rules-before.js jsinv-ext/rules.js > /dev/null \
     && diff -q /tmp/jsinv-rules-before.json burp/src/main/resources/jsinv/rules.json > /dev/null; then
    ok "rules.js and rules.json match jsinv_core.py"
  else
    bad "rules.js or rules.json was STALE - regenerated now; review and commit them"
    diff /tmp/jsinv-rules-before.js jsinv-ext/rules.js | head -20
  fi
else
  bad "gen_js_rules.py"; tail -20 /tmp/jsinv-gen.log
fi

step "3. Detection engine (JavaScript) - must match Python exactly"
if node jsinv-ext/selftest.js > /tmp/jsinv-js.log 2>&1; then
  # Exit 0 is not enough: a cross-platform entry-point bug once made this run
  # nothing at all and still succeed. Demand the summary line it must print.
  if grep -qE '^[0-9]+ passed' /tmp/jsinv-js.log; then
    ok "$(grep -E '^[0-9]+ passed' /tmp/jsinv-js.log | tail -1)"
  else
    bad "javascript self-test produced no summary - it exited 0 without running"
    tail -10 /tmp/jsinv-js.log
  fi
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

step "6. Montoya Burp extension (Java)"
# Built first: the parity tests below compare its engine with Python and JavaScript.
if command -v gradle > /dev/null && command -v java > /dev/null; then
  if (cd burp && gradle --no-daemon -q jar selftest fakeBurpTest) > /tmp/jsinv-java.log 2>&1; then
    ok "jar built; $(grep -E '^[0-9]+ passed.*java engine' /tmp/jsinv-java.log | tail -1)"
    ok "simulated Burp: $(grep -E '^[0-9]+ passed' /tmp/jsinv-java.log | tail -1)"
  else
    bad "Montoya extension"; grep -v "Picked up" /tmp/jsinv-java.log | tail -30
  fi
  if (cd burp && gradle --no-daemon -q pythonBurpTest) > /tmp/jsinv-jython.log 2>&1; then
    ok "Python build on Jython, simulated Burp: $(grep -E '^[0-9]+ passed' /tmp/jsinv-jython.log | tail -1)"
  else
    bad "Python Burp extension"; grep -v "Picked up" /tmp/jsinv-jython.log | tail -60
  fi
else
  printf '   \033[33mskip\033[0m Java 17+ and Gradle not installed: the parity tests below skip Java\n'
fi

step "7. Python syntax"
if python3 -m py_compile jsinv_core.py jsinv.py jsinv_burp.py gen_js_rules.py build_ext.py 2>/tmp/jsinv-pyc.log; then
  ok "all python files compile"
else
  bad "python compile"; cat /tmp/jsinv-pyc.log
fi
if python3 tests/sync_server_test.py > /tmp/jsinv-sync.log 2>&1; then
  ok "Burp sync endpoint: $(tail -1 /tmp/jsinv-sync.log)"
else
  bad "Burp sync endpoint"; cat /tmp/jsinv-sync.log
fi
if python3 tests/output_test.py > /tmp/jsinv-out.log 2>&1; then
  ok "report output and link safety (python): $(tail -1 /tmp/jsinv-out.log)"
else
  bad "report output (python)"; cat /tmp/jsinv-out.log
fi
if node tests/export-test.mjs > /tmp/jsinv-exp.log 2>&1; then
  ok "report output (extension): $(tail -1 /tmp/jsinv-exp.log)"
else
  bad "report output (extension)"; cat /tmp/jsinv-exp.log
fi
if python3 tests/npm_name_test.py > /tmp/jsinv-npm.log 2>&1; then
  ok "OSV package names (python): $(tail -1 /tmp/jsinv-npm.log)"
else
  bad "OSV package names (python)"; cat /tmp/jsinv-npm.log
fi
if python3 tests/manifest_test.py > /tmp/jsinv-man.log 2>&1; then
  ok "manifest keys are not requested as paths: $(tail -1 /tmp/jsinv-man.log)"
else
  bad "manifest assets"; cat /tmp/jsinv-man.log
fi
if python3 tests/discovery_test.py > /tmp/jsinv-disc.log 2>&1; then
  ok "link discovery, CLI and Burp: $(tail -1 /tmp/jsinv-disc.log)"
else
  bad "link discovery"; cat /tmp/jsinv-disc.log
fi
if python3 tests/crawl_test.py > /tmp/jsinv-crawl.log 2>&1; then
  ok "CLI crawl of a local site: $(tail -1 /tmp/jsinv-crawl.log)"
else
  bad "CLI crawl"; cat /tmp/jsinv-crawl.log
fi
if python3 tests/cred_scope_test.py > /tmp/jsinv-cred.log 2>&1; then
  ok "CLI keeps -H/--cookie on the target host: $(tail -1 /tmp/jsinv-cred.log)"
else
  bad "CLI credential scoping"; cat /tmp/jsinv-cred.log
fi
if JSINV_PY=python3 node tests/osv-parity.mjs > /tmp/jsinv-osv.log 2>&1; then
  ok "OSV matching, all engines: $(tail -1 /tmp/jsinv-osv.log)"
else
  bad "OSV parity"; cat /tmp/jsinv-osv.log
fi
if node tests/collector-funcs.mjs > /tmp/jsinv-funcs.log 2>&1; then
  ok "retire.js in-page reads, without eval: $(tail -1 /tmp/jsinv-funcs.log)"
else
  bad "retire.js in-page reads"; cat /tmp/jsinv-funcs.log
fi
if node tests/background-test.mjs > /tmp/jsinv-bg.log 2>&1; then
  ok "browser background, requests made: $(tail -1 /tmp/jsinv-bg.log)"
else
  bad "browser background"; cat /tmp/jsinv-bg.log
fi
if node tests/scope-test.mjs > /tmp/jsinv-scope.log 2>&1; then
  ok "browser In-scope only rules: $(tail -1 /tmp/jsinv-scope.log)"
else
  bad "scope rules"; cat /tmp/jsinv-scope.log
fi
if JSINV_PY=python3 node tests/engine-parity.mjs > /tmp/jsinv-parity.log 2>&1; then
  ok "detection parity: $(tail -1 /tmp/jsinv-parity.log)"
else
  bad "detection parity"; tail -30 /tmp/jsinv-parity.log
fi
rm -rf __pycache__ 2>/dev/null || true

step "8. JavaScript parses"
if node tests/parse-check.mjs > /tmp/jsinv-jsparse.log 2>&1; then
  ok "$(tail -1 /tmp/jsinv-jsparse.log)"
else
  bad "javascript parse"; cat /tmp/jsinv-jsparse.log
fi

step "9. PowerShell runner (check.ps1) has no parse-fatal constructs"
# check.ps1 cannot be executed here, so it is the one file where a syntax error
# ships unnoticed. It did once. This is a narrow linter, not a parser.
if python3 tests/ps_lint.py > /tmp/jsinv-pslint.log 2>&1; then
  ok "$(head -1 /tmp/jsinv-pslint.log | sed 's/^ *ok *//')"
else
  bad "check.ps1"; cat /tmp/jsinv-pslint.log
fi

if [ "$QUICK" = "0" ]; then
  step "10. Browser end-to-end (Chromium)"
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

if [ "$QUICK" = "0" ]; then
  step "11. Firefox: scanning and redirects"
  if command -v "${GECKODRIVER:-geckodriver}" > /dev/null && command -v "${FIREFOX:-firefox}" > /dev/null; then
    if node tests/firefox-redirect.mjs > /tmp/jsinv-ff.log 2>&1; then
      ok "$(head -1 /tmp/jsinv-ff.log): $(tail -1 /tmp/jsinv-ff.log)"
    else
      bad "Firefox"; tail -30 /tmp/jsinv-ff.log
    fi
  else
    printf '   \033[33mskip\033[0m Firefox and geckodriver not on PATH (or set FIREFOX and GECKODRIVER)\n'
  fi
fi

printf '\n\033[1m%d passed, %d failed\033[0m\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
