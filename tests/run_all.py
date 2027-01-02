"""Run every test file in this folder. check.sh, check.ps1 and CI all call this, so a
new test file needs no wiring.

    python3 tests/run_all.py
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# These need Jython or a browser; the callers run them as steps of their own.
ELSEWHERE = {"burp_python_test.py", "e2e.mjs", "firefox-redirect.mjs", os.path.basename(__file__)}

failed = 0
names = sorted(n for n in os.listdir(HERE) if n.endswith((".py", ".mjs")) and n not in ELSEWHERE)
for name in names:
    runner = sys.executable if name.endswith(".py") else "node"
    run = subprocess.run([runner, os.path.join(HERE, name)], cwd=os.path.dirname(HERE),
                         env=dict(os.environ, JSINV_PY=sys.executable, PYTHONIOENCODING="utf-8"),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
    lines = run.stdout.strip().splitlines()
    # Exit 0 with no output is a test that never ran, not one that passed.
    ok = run.returncode == 0 and bool(lines)
    failed += not ok
    print("%s  %-22s %s" % ("ok  " if ok else "FAIL", name, lines[-1].strip() if ok else ""), flush=True)
    if not ok:
        print("\n".join(lines) or "no output (exit code %d)" % run.returncode, flush=True)
print("%d test files, %d failed" % (len(names), failed))
sys.exit(1 if failed else 0)
