# check.ps1 - everything that must pass before a commit or a release, on Windows.
#
# The PowerShell twin of check.sh. Same checks, same order, same exit code, so it
# does not matter which one you or CI runs.
#
#   .\check.ps1          full run (adds the browser end-to-end test if available)
#   .\check.ps1 -Quick   skip the browser test
#
# If PowerShell refuses to run it:
#   powershell -ExecutionPolicy Bypass -File .\check.ps1
#
# Requires python and node on PATH. `python` is used rather than `python3`,
# which is how the python.org installer sets things up on Windows.

[CmdletBinding()]
param([switch]$Quick)

$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

$script:Pass = 0
$script:Fail = 0
function Step($t) { Write-Host "`n== $t" -ForegroundColor White }
function Ok($t)   { Write-Host "   ok   $t" -ForegroundColor Green; $script:Pass++ }
function Bad($t)  { Write-Host "   FAIL $t" -ForegroundColor Red;   $script:Fail++ }
function Skip($t) { Write-Host "   skip $t" -ForegroundColor Yellow }

# python3 does not exist on a stock Windows install; fall back sensibly.
$py = "python"
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
    if (Get-Command py -ErrorAction SilentlyContinue) { $py = "py" }
    elseif (Get-Command python3 -ErrorAction SilentlyContinue) { $py = "python3" }
    else { Write-Host "python not found on PATH" -ForegroundColor Red; exit 1 }
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    Write-Host "node not found on PATH" -ForegroundColor Red; exit 1
}

$tmp = $env:TEMP

Step "1. Detection engine (Python)"
$pyOut = & $py jsinv.py --selftest 2>&1
if ($LASTEXITCODE -eq 0) { Ok (($pyOut | Select-Object -Last 1) -join "") }
else { Bad "python self-test"; $pyOut | Select-Object -Last 20 | ForEach-Object { "      $_" } }

Step "2. Generated rules are in sync with the core"
# The worst bug class in this project was a hand-copied detector table drifting
# out of sync. rules.js is generated; if regenerating changes it, someone edited
# the generated file or forgot to rebuild after touching jsinv_core.py.
$before = Join-Path $tmp "jsinv-rules-before.js"
Copy-Item jsinv-ext\rules.js $before -Force
$genOut = & $py gen_js_rules.py 2>&1
if ($LASTEXITCODE -ne 0) {
    Bad "gen_js_rules.py"; $genOut | Select-Object -Last 20 | ForEach-Object { "      $_" }
} else {
    # Compare bytes, not lines: a CRLF slip is exactly the kind of difference
    # that must be caught rather than silently normalised away.
    $a = [IO.File]::ReadAllBytes($before)
    $b = [IO.File]::ReadAllBytes("jsinv-ext\rules.js")
    if ($a.Length -eq $b.Length -and -not (Compare-Object $a $b -SyncWindow 0)) {
        Ok "rules.js matches jsinv_core.py"
    } else {
        Bad "rules.js was STALE - it has now been regenerated; review and commit it"
        (Compare-Object (Get-Content $before) (Get-Content jsinv-ext\rules.js) |
            Select-Object -First 10 | Out-String) -split "`n" | ForEach-Object { "      $_" }
    }
}

Step "3. Detection engine (JavaScript) - must match Python exactly"
$jsOut = & node jsinv-ext\selftest.js 2>&1
if ($LASTEXITCODE -eq 0) { Ok (($jsOut | Select-Object -Last 1) -join "") }
else { Bad "javascript self-test"; $jsOut | Select-Object -Last 30 | ForEach-Object { "      $_" } }

Step "4. Both engines agree on the same number of checks"
$pyN = ([regex]::Match(($pyOut -join "`n"), '(?m)^(\d+) passed')).Groups[1].Value
$jsN = ([regex]::Match(($jsOut -join "`n"), '(?m)^(\d+) passed')).Groups[1].Value
if ($pyN -and $pyN -eq $jsN) { Ok "both report $pyN passing checks" }
else { Bad "parity mismatch: python=$pyN javascript=$jsN" }

Step "5. Extension portability lint and build"
$buildOut = & $py build_ext.py 2>&1
if ($LASTEXITCODE -eq 0) {
    Ok "packages built"
    $buildOut | Select-String -Pattern "background:|identical|KB" | ForEach-Object { "        $_" }
} else { Bad "build_ext.py"; $buildOut | Select-Object -Last 25 | ForEach-Object { "      $_" } }

Step "6. Python syntax (all targets, including the Jython extension)"
$pycOut = & $py -m py_compile jsinv_core.py jsinv.py jsinv_burp.py gen_js_rules.py build_ext.py 2>&1
if ($LASTEXITCODE -eq 0) { Ok "all python files compile" }
else { Bad "python compile"; $pycOut | ForEach-Object { "      $_" } }
Remove-Item -Recurse -Force __pycache__ -ErrorAction SilentlyContinue

Step "7. JavaScript parses"
$jsBad = $false
foreach ($f in (Get-ChildItem jsinv-ext\*.js) + (Get-Item jsinv-collect.js)) {
    $p = $f.FullName -replace '\\', '/'
    $src = @"
const fs=require('fs'),vm=require('vm');
try { new vm.SourceTextModule(fs.readFileSync('$p','utf8'),{identifier:'$p'}); }
catch(e){ console.error('$($f.Name): '+e.message); process.exit(1); }
"@
    $out = & node --experimental-vm-modules -e $src 2>&1
    if ($LASTEXITCODE -ne 0) { $jsBad = $true; Write-Host "      $out" }
}
if (-not $jsBad) { Ok "all javascript parses" } else { Bad "javascript parse" }

if (-not $Quick) {
    Step "8. Browser end-to-end (Chromium)"
    # No xvfb needed on Windows: Chromium runs headed natively.
    $hasPw = Test-Path "node_modules\playwright"
    if (-not $hasPw) { $hasPw = (& node -e "require('playwright')" 2>&1; $LASTEXITCODE -eq 0) }
    if ($hasPw) {
        $e2e = & node tests\e2e.mjs 2>&1
        if ($LASTEXITCODE -eq 0) {
            Ok (($e2e | Select-String "ALL CHECKS PASSED" | Select-Object -Last 1) -join "")
        } else { Bad "browser end-to-end"; $e2e | Select-Object -Last 30 | ForEach-Object { "      $_" } }
    } else {
        Skip "playwright not installed (npm i -D playwright; npx playwright install chromium)"
    }
}

Write-Host "`n$script:Pass passed, $script:Fail failed" -ForegroundColor White
if ($script:Fail -gt 0) { exit 1 }
exit 0
