# check.ps1 - everything that must pass before a commit or a release, on Windows.
#
# The PowerShell twin of check.sh: same checks, same order, same exit code.
#
#   .\check.ps1          full run (adds the browser end-to-end test if available)
#   .\check.ps1 -Quick   skip the browser test
#
# If PowerShell refuses to run it:
#   powershell -ExecutionPolicy Bypass -File .\check.ps1
#
# Style note: every external command goes on its own line and $LASTEXITCODE is
# read immediately after. PowerShell cannot parse a statement separator inside a
# parenthesised expression, so "(& node -e '...' ; $LASTEXITCODE -eq 0)" is a
# syntax error, not a runtime one - the whole file fails to parse. Keeping the
# style boring is what stops that happening again.

[CmdletBinding()]
param([switch]$Quick)

Set-Location $PSScriptRoot

$script:Pass = 0
$script:Fail = 0

function Step($text) {
    Write-Host ""
    Write-Host "== $text" -ForegroundColor White
}
function Ok($text) {
    Write-Host "   ok   $text" -ForegroundColor Green
    $script:Pass = $script:Pass + 1
}
function Bad($text) {
    Write-Host "   FAIL $text" -ForegroundColor Red
    $script:Fail = $script:Fail + 1
}
function Skip($text) {
    Write-Host "   skip $text" -ForegroundColor Yellow
}
function ShowTail($lines, $count) {
    $tail = $lines | Select-Object -Last $count
    foreach ($line in $tail) {
        Write-Host "      $line"
    }
}

# python3 does not exist on a stock Windows install.
$py = $null
foreach ($candidate in @("python", "py", "python3")) {
    if (Get-Command $candidate -ErrorAction SilentlyContinue) {
        $py = $candidate
        break
    }
}
if (-not $py) {
    Write-Host "python not found on PATH" -ForegroundColor Red
    exit 1
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host "node not found on PATH" -ForegroundColor Red
    exit 1
}

Step "1. Detection engine (Python)"
$pyOut = & $py jsinv.py --selftest 2>&1
$pyCode = $LASTEXITCODE
$pyText = $pyOut -join "`n"
$pyMatch = [regex]::Match($pyText, '(?m)^(\d+) passed.*$')
if ($pyCode -eq 0 -and $pyMatch.Success) {
    Ok $pyMatch.Value
} else {
    Bad "python self-test"
    ShowTail $pyOut 20
}

Step "2. Generated rules are in sync with the core"
# The worst bug class in this project was a hand-copied detector table drifting
# out of sync. rules.js is generated; if regenerating changes it, someone edited
# the generated file or forgot to rebuild after touching jsinv_core.py.
$before = Join-Path $env:TEMP "jsinv-rules-before.js"
Copy-Item "jsinv-ext\rules.js" $before -Force
$jsonPath = "burp\src\main\resources\jsinv\rules.json"
$beforeJson = Join-Path $env:TEMP "jsinv-rules-before.json"
Copy-Item $jsonPath $beforeJson -Force
$genOut = & $py gen_js_rules.py 2>&1
$genCode = $LASTEXITCODE
if ($genCode -ne 0) {
    Bad "gen_js_rules.py"
    ShowTail $genOut 20
} else {
    # Hash comparison catches a CRLF slip too, which a line-by-line compare
    # would quietly normalise away.
    $hashBefore = (Get-FileHash $before -Algorithm SHA256).Hash
    $hashAfter = (Get-FileHash "jsinv-ext\rules.js" -Algorithm SHA256).Hash
    $jsonSame = (Get-FileHash $beforeJson -Algorithm SHA256).Hash -eq (Get-FileHash $jsonPath -Algorithm SHA256).Hash
    if ($hashBefore -eq $hashAfter -and $jsonSame) {
        Ok "rules.js and rules.json match jsinv_core.py"
    } else {
        Bad "rules.js or rules.json was STALE - regenerated now; review and commit them"
        $diff = Compare-Object (Get-Content $before) (Get-Content "jsinv-ext\rules.js")
        ShowTail $diff 10
    }
}

Step "3. Detection engine (JavaScript) - must match Python exactly"
$jsOut = & node "jsinv-ext\selftest.js" 2>&1
$jsCode = $LASTEXITCODE
$jsText = $jsOut -join "`n"
$jsMatch = [regex]::Match($jsText, '(?m)^(\d+) passed.*$')
if ($jsCode -eq 0 -and $jsMatch.Success) {
    Ok $jsMatch.Value
} elseif ($jsCode -eq 0) {
    # Exit 0 is not enough: a cross-platform entry-point bug once made this run
    # nothing at all and still succeed.
    Bad "javascript self-test produced no summary - it exited 0 without running"
    ShowTail $jsOut 10
} else {
    Bad "javascript self-test"
    ShowTail $jsOut 30
}

Step "4. Both engines agree on the same number of checks"
$pyN = $pyMatch.Groups[1].Value
$jsN = $jsMatch.Groups[1].Value
if ($pyN -ne "" -and $pyN -eq $jsN) {
    Ok "both report $pyN passing checks"
} else {
    Bad "parity mismatch: python=$pyN javascript=$jsN"
}

Step "5. Extension portability lint and build"
$buildOut = & $py build_ext.py 2>&1
$buildCode = $LASTEXITCODE
if ($buildCode -eq 0) {
    Ok "packages built"
    $interesting = $buildOut | Select-String -Pattern "background:", "identical", "KB"
    foreach ($line in $interesting) {
        Write-Host "        $line"
    }
} else {
    Bad "build_ext.py"
    ShowTail $buildOut 25
}

Step "6. Montoya Burp extension (Java)"
# Built first: the parity tests below compare its engine with Python and JavaScript.
if ((Get-Command gradle -ErrorAction SilentlyContinue) -and (Get-Command java -ErrorAction SilentlyContinue)) {
    Push-Location burp
    $javaOut = & gradle --no-daemon -q jar selftest fakeBurpTest 2>&1
    $javaCode = $LASTEXITCODE
    Pop-Location
    if ($javaCode -eq 0) {
        Ok "jar built; $($javaOut | Select-String -Pattern 'java engine' | Select-Object -Last 1)"
        Ok "simulated Burp: $($javaOut | Select-Object -Last 1)"
    } else {
        Bad "Montoya extension"
        ShowTail $javaOut 30
    }
    Push-Location burp
    $jyOut = & gradle --no-daemon -q pythonBurpTest 2>&1
    $jyCode = $LASTEXITCODE
    Pop-Location
    if ($jyCode -eq 0) {
        Ok "Python build on Jython, simulated Burp: $($jyOut | Select-Object -Last 1)"
    } else {
        Bad "Python Burp extension"
        ShowTail $jyOut 60
    }
} else {
    Write-Host "   skip Java 17+ and Gradle not installed: the parity tests below skip Java" -ForegroundColor Yellow
}

Step "7. Python syntax"
$pycOut = & $py -m py_compile jsinv_core.py jsinv.py jsinv_burp.py gen_js_rules.py build_ext.py 2>&1
$pycCode = $LASTEXITCODE
if ($pycCode -eq 0) {
    Ok "all python files compile"
} else {
    Bad "python compile"
    ShowTail $pycOut 20
}
$syncOut = & $py tests/sync_server_test.py 2>&1
$syncCode = $LASTEXITCODE
if ($syncCode -eq 0) {
    Ok "Burp sync endpoint: $($syncOut | Select-Object -Last 1)"
} else {
    Bad "Burp sync endpoint"
    ShowTail $syncOut 20
}
$outOut = & $py tests/output_test.py 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "report output and link safety (python): $($outOut | Select-Object -Last 1)"
} else {
    Bad "report output (python)"
    ShowTail $outOut 20
}
$expOut = & node "tests\export-test.mjs" 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "report output (extension): $($expOut | Select-Object -Last 1)"
} else {
    Bad "report output (extension)"
    ShowTail $expOut 20
}
$npmOut = & $py tests/npm_name_test.py 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "OSV package names (python): $($npmOut | Select-Object -Last 1)"
} else {
    Bad "OSV package names (python)"
    ShowTail $npmOut 20
}
$manOut = & $py tests/manifest_test.py 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "manifest keys are not requested as paths: $($manOut | Select-Object -Last 1)"
} else {
    Bad "manifest assets"
    ShowTail $manOut 20
}
$discOut = & $py tests/discovery_test.py 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "link discovery, CLI and Burp: $($discOut | Select-Object -Last 1)"
} else {
    Bad "link discovery"
    ShowTail $discOut 20
}
$crawlOut = & $py tests/crawl_test.py 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "CLI crawl of a local site: $($crawlOut | Select-Object -Last 1)"
} else {
    Bad "CLI crawl"
    ShowTail $crawlOut 20
}
$credOut = & $py tests/cred_scope_test.py 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "CLI keeps -H/--cookie on the target host: $($credOut | Select-Object -Last 1)"
} else {
    Bad "CLI credential scoping"
    ShowTail $credOut 20
}
$env:JSINV_PY = $py
$osvOut = & node "tests\osv-parity.mjs" 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "OSV matching, all engines: $($osvOut | Select-Object -Last 1)"
} else {
    Bad "OSV parity"
    ShowTail $osvOut 20
}
$funcsOut = & node "tests\collector-funcs.mjs" 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "retire.js in-page reads, without eval: $($funcsOut | Select-Object -Last 1)"
} else {
    Bad "retire.js in-page reads"
    ShowTail $funcsOut 20
}
$bgOut = & node "tests\background-test.mjs" 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "browser background, requests made: $($bgOut | Select-Object -Last 1)"
} else {
    Bad "browser background"
    ShowTail $bgOut 20
}
$scopeOut = & node "tests\scope-test.mjs" 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "browser In-scope only rules: $($scopeOut | Select-Object -Last 1)"
} else {
    Bad "scope rules"
    ShowTail $scopeOut 20
}
$parityOut = & node "tests\engine-parity.mjs" 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "detection parity: $($parityOut | Select-Object -Last 1)"
} else {
    Bad "detection parity"
    ShowTail $parityOut 30
}
Remove-Item -Recurse -Force "__pycache__" -ErrorAction SilentlyContinue

Step "8. JavaScript parses"
$parseOut = & node "tests\parse-check.mjs" 2>&1
$parseCode = $LASTEXITCODE
if ($parseCode -eq 0) {
    Ok "$parseOut"
} else {
    Bad "javascript parse"
    ShowTail $parseOut 20
}

if (-not $Quick) {
    Step "9. Browser end-to-end (Chromium)"
    # No xvfb needed on Windows: Chromium runs headed natively.
    & node -e "require('playwright')" 2>$null
    $hasPlaywright = ($LASTEXITCODE -eq 0)
    if ($hasPlaywright) {
        $e2eOut = & node "tests\e2e.mjs" 2>&1
        $e2eCode = $LASTEXITCODE
        if ($e2eCode -eq 0) {
            Ok "all browser checks passed"
        } else {
            Bad "browser end-to-end"
            ShowTail $e2eOut 30
        }
    } else {
        Skip "playwright not installed (npm i -D playwright, then npx playwright install chromium)"
    }
}

if (-not $Quick) {
    Step "10. Firefox: scanning and redirects"
    $gecko = if ($env:GECKODRIVER) { $env:GECKODRIVER } else { "geckodriver" }
    if (Get-Command $gecko -ErrorAction SilentlyContinue) {
        # geckodriver finds an installed Firefox by itself on Windows.
        $ffOut = & node "tests\firefox-redirect.mjs" 2>&1
        if ($LASTEXITCODE -eq 0) {
            Ok "Firefox: $($ffOut | Select-Object -Last 1)"
        } else {
            Bad "Firefox"
            ShowTail $ffOut 30
        }
    } else {
        Skip "geckodriver not on PATH (or set GECKODRIVER)"
    }
}

Write-Host ""
Write-Host "$script:Pass passed, $script:Fail failed" -ForegroundColor White
if ($script:Fail -gt 0) {
    exit 1
}
exit 0
