#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tests/ps_lint.py - a narrow syntax checker for check.ps1.

WHY THIS EXISTS

    check.ps1 is the one file in this repo that cannot be executed on Linux or
    macOS, so it is the one file where a syntax error ships unnoticed. It did
    exactly that once: a statement separator inside a parenthesised expression,

        $hasPw = (& node -e "require('playwright')" 2>&1; $LASTEXITCODE -eq 0)

    which PowerShell rejects at PARSE time, so the whole script failed to load
    rather than just that line misbehaving.

    This is not a PowerShell parser and never will be. It checks the handful of
    mistakes that are easy to make and fatal when made, and it runs in CI so a
    future edit to check.ps1 is checked by something, rather than by nobody.

    If you have pwsh available, the real check is better and worth preferring:

        pwsh -NoProfile -Command "[void][System.Management.Automation.Language.Parser]::ParseFile('check.ps1',[ref]$null,[ref]$errs); $errs"

Usage:  python3 tests/ps_lint.py [path/to/script.ps1]
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT = os.path.join(os.path.dirname(HERE), "check.ps1")


def strip_strings_and_comments(line):
    """Blank out string literals and trailing comments, preserving length.

    Length is preserved so reported column numbers still point at the right
    place in the original line.
    """
    out = []
    i = 0
    quote = None
    while i < len(line):
        ch = line[i]
        if quote:
            out.append(" ")
            if ch == quote:
                # doubled quote is an escaped quote inside a PowerShell string
                if i + 1 < len(line) and line[i + 1] == quote:
                    out.append(" ")
                    i += 2
                    continue
                quote = None
            elif ch == "`" and quote == '"':
                out.append(" ")
                i += 2
                continue
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            out.append(" ")
            i += 1
            continue
        if ch == "#":
            out.extend(" " * (len(line) - i))
            break
        out.append(ch)
        i += 1
    return "".join(out), quote is not None


def check(path):
    problems = []
    try:
        with open(path, encoding="utf-8-sig") as f:
            raw_lines = f.read().split("\n")
    except OSError as exc:
        return [("-", 0, str(exc))]

    depth_paren = 0
    depth_brace = 0
    in_herestring = False
    paren_stack = []

    for n, raw in enumerate(raw_lines, 1):
        line = raw.rstrip("\r")

        # here-strings swallow everything until a terminator at column 0
        if in_herestring:
            if re.match(r'^(?:"@|\'@)', line):
                in_herestring = False
            continue
        if re.search(r'@(?:"|\')\s*$', line):
            in_herestring = True
            continue

        code, unterminated = strip_strings_and_comments(line)
        if unterminated:
            problems.append((path, n, "unterminated string literal"))
            continue

        # --- the bug that shipped: a statement separator inside ( ... ) -------
        # ';' is legal inside $( ), @( ) and a script block { }, but not inside
        # a plain grouping expression. A stack is needed rather than a flag:
        # "if (x) { y = (a; b) }" has a brace before the ';' yet the ';' is
        # still inside a plain paren.
        stack = list(paren_stack)
        j = 0
        while j < len(code):
            ch = code[j]
            if ch == "(":
                prev = code[j - 1] if j else ""
                stack.append("sub" if prev in ("$", "@") else "group")
            elif ch == "{":
                stack.append("block")
            elif ch in (")", "}"):
                if stack:
                    stack.pop()
            elif ch == ";":
                # find the innermost grouping construct we are inside
                innermost = next((x for x in reversed(stack)
                                  if x in ("group", "sub", "block")), None)
                if innermost == "group":
                    problems.append((
                        path, n,
                        "';' inside a parenthesised expression at column %d - "
                        "PowerShell cannot parse this. Split it into separate "
                        "statements, or use $( ... )." % (j + 1)))
            j += 1

        # --- redirection inside a grouping expression -------------------------
        for m in re.finditer(r'\d?>&?\d?', code):
            before = code[:m.start()]
            if before.count("(") - before.count(")") + depth_paren > 0:
                if re.match(r'\d*>', m.group()):
                    problems.append((
                        path, n,
                        "redirection inside a parenthesised expression at column "
                        "%d - assign the command output on its own line instead"
                        % (m.start() + 1)))
                    break

        # carry the construct stack to the next line
        for ch in code:
            if ch == "(":
                paren_stack.append("group")
            elif ch == "{":
                paren_stack.append("block")
            elif ch in (")", "}") and paren_stack:
                paren_stack.pop()

        depth_paren += code.count("(") - code.count(")")
        depth_brace += code.count("{") - code.count("}")
        if depth_paren < 0:
            problems.append((path, n, "closing ')' with no matching '('"))
            depth_paren = 0
        if depth_brace < 0:
            problems.append((path, n, "closing '}' with no matching '{'"))
            depth_brace = 0

    if in_herestring:
        problems.append((path, len(raw_lines), 'here-string never terminated'))
    if depth_paren:
        problems.append((path, len(raw_lines), "%d unclosed '('" % depth_paren))
    if depth_brace:
        problems.append((path, len(raw_lines), "%d unclosed '{'" % depth_brace))

    # param()/CmdletBinding must precede any other statement
    for line in raw_lines:
        t = line.strip()
        if not t or t.startswith("#"):
            continue
        if not (t.startswith("[CmdletBinding") or t.startswith("param")):
            problems.append((path, 1, "first statement is %r; param() must come "
                                      "before any other statement" % t[:40]))
        break

    return problems


def main():
    paths = sys.argv[1:] or [DEFAULT]
    total = 0
    for path in paths:
        problems = check(path)
        total += len(problems)
        name = os.path.basename(path)
        if problems:
            for p, n, msg in problems:
                print("  FAIL %s:%s  %s" % (name, n, msg))
        else:
            print("  ok   %s: no parse-fatal constructs found" % name)
    if total:
        print("\n%d problem(s). This linter is narrow; a clean result is not a "
              "guarantee, but a dirty one is always real." % total)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
