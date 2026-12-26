# One-command live regression: builds the sim exe once, asks for administrator rights ONCE (one UAC prompt), then runs
#   1. scripts\verify-strategies.ps1                (every strategy against the simulator, DoH, stop)
#   2. scripts\verify-selfheal.ps1                  (the self-healing supervisor, scenarios a-f)
#   3. scripts\verify-browser.ps1 -OnlyAuto         (a real browser through Auto and the new methods)
#   4. scripts\verify-scan.ps1                      (the Scan against every simulated box, and ordinary sites under every method)
#   5. scripts\verify-app.ps1                       (the tray app's own worker: connect, Scan, Use, Apply, test, measure, Cancel, report, Quit)
# one after the other, with no prompt in between, and prints one combined summary.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify-all.ps1 [-NoPause] [-NoBuild]
# Needs internet access, curl.exe and Chrome or Edge (for the browser part). Expected time: about 40 minutes
# (strategies about 2.5, self-heal about 7.5, browser about 6, scan about 7) and about 15 for the app, which also uses up to 400 MB.
#
# The sub-scripts are reused as they are (no copied code): each is started elevated with -Elevated -NoPause, so none of
# them builds, asks for UAC or waits for Enter. Each keeps its own report in the repository root:
#   verify-report.txt, verify-selfheal-report.txt, verify-browser-report.txt, verify-scan-report.txt
# and this script adds verify-all-report.txt (the combined summary; the reports are NOT merged into it).
# Exit code: 0 all PASS; 1 at least one FAIL (or a sub-script that wrote no report); 3 no FAIL but something INVALID
# (a baseline did not fail: nothing is proven); 2 build, elevation or setup problem.
param([switch]$Elevated, [switch]$NoPause, [switch]$NoBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\sim\release\karasu-dpi-cli.exe'
$combined = Join-Path $root 'verify-all-report.txt'

# name, script, extra arguments, report file
$parts = @(
    @{ Name = 'strategies'; Script = 'verify-strategies.ps1'; Extra = @();            Report = 'verify-report.txt' },
    @{ Name = 'self-heal';  Script = 'verify-selfheal.ps1';   Extra = @();            Report = 'verify-selfheal-report.txt' },
    @{ Name = 'browser';    Script = 'verify-browser.ps1';    Extra = @('-OnlyAuto'); Report = 'verify-browser-report.txt' },
    @{ Name = 'scan';       Script = 'verify-scan.ps1';       Extra = @();            Report = 'verify-scan-report.txt' },
    @{ Name = 'app';        Script = 'verify-app.ps1';        Extra = @();            Report = 'verify-app-report.txt' }
)

if (-not $Elevated) {
    if (-not $NoBuild) {
        Push-Location $root
        try {
            Write-Host 'Building sim exe once: cargo build --release --features sim --target-dir target\sim'
            & cargo build --release --features sim --target-dir target\sim
            if ($LASTEXITCODE -ne 0) { Write-Host "BUILD FAILED (cargo exit $LASTEXITCODE)"; exit 2 }
        } finally { Pop-Location }
    }
    if (-not (Test-Path $exe)) { Write-Host "BUILD FAILED: missing $exe"; exit 2 }
    # Old reports go now, so a report found later is from this run.
    foreach ($f in @($combined) + @($parts | ForEach-Object { Join-Path $root $_.Report })) { if (Test-Path $f) { Remove-Item $f -Force } }
    try {
        $elevArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Elevated')
        if ($NoPause) { $elevArgs += '-NoPause' }
        $p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList $elevArgs
    } catch {
        Write-Host "Elevation failed or was cancelled: $($_.Exception.Message)"; exit 2
    }
    # A missing combined report or an unknown exit code is a setup problem (2), never a pass.
    if (-not (Test-Path $combined)) { Write-Host 'No combined report was written.'; exit 2 }
    Get-Content $combined
    if (($null -eq $p) -or ($null -eq $p.ExitCode)) { Write-Host 'The elevated run gave no exit code.'; exit 2 }
    exit ([int]$p.ExitCode)
}

# ---------------- elevated part ----------------
$lines = New-Object System.Collections.Generic.List[string]
function Add-Line([string]$s) { $lines.Add($s); Write-Host $s }

$rows = New-Object System.Collections.Generic.List[object]
# Old reports go before every run (also when this part is started directly with -Elevated).
foreach ($f in @($combined) + @($parts | ForEach-Object { Join-Path $root $_.Report })) { if (Test-Path $f) { Remove-Item $f -Force } }
$total = [System.Diagnostics.Stopwatch]::StartNew()
Add-Line "Karasu DPI combined live verification  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line "exe: $exe"

try {
    if (-not (Test-Path $exe)) { throw "Missing $exe (build it first, or run without -NoBuild)" }
    foreach ($part in $parts) {
        $script = Join-Path $PSScriptRoot $part.Script
        $report = Join-Path $root $part.Report
        Add-Line ''
        Add-Line "######## $($part.Name): $($part.Script) $($part.Extra -join ' ') ########"
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $code = -99
        try {
            $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script, '-Elevated', '-NoPause') + $part.Extra
            & powershell.exe @argList | Out-Host
            $code = $LASTEXITCODE
        } catch {
            Add-Line "!! could not run $($part.Script): $($_.Exception.Message)"
        }
        $secs = [math]::Round($sw.Elapsed.TotalSeconds)
        # The verdict line of the sub-report is the evidence; the exit code must agree with it.
        $overall = 'no report'
        if (Test-Path $report) {
            $ov = @(Select-String -Path $report -Pattern '^OVERALL: .*' | Select-Object -Last 1)
            if ($ov.Count -gt 0) { $overall = $ov[0].Matches[0].Value } else { $overall = 'report without an OVERALL line' }
        }
        $verdict = if (($code -eq 0) -and ($overall -like 'OVERALL: PASS*')) { 'PASS' }
                   elseif ($code -eq 3) { 'INVALID' }
                   else { 'FAIL' }
        Add-Line "-> $($part.Name): exit code $code, $overall, $secs s, report: $report"
        $rows.Add([pscustomobject]@{ Part = $part.Name; Verdict = $verdict; ExitCode = $code; Seconds = $secs; Overall = $overall; Report = $part.Report })
    }
} catch {
    Add-Line ''
    Add-Line "!! SCRIPT ERROR: $($_.Exception.Message)"
    $rows.Add([pscustomobject]@{ Part = 'script'; Verdict = 'FAIL'; ExitCode = -1; Seconds = 0; Overall = $_.Exception.Message; Report = '' })
}

$mins = [math]::Round($total.Elapsed.TotalMinutes, 1)
Add-Line ''
Add-Line '=== COMBINED SUMMARY ==='
$table = ($rows | Select-Object Part, Verdict, ExitCode, Seconds, Overall, Report | Format-Table -AutoSize -Wrap | Out-String -Width 220)
foreach ($l in ($table -split "`r?`n")) { if ($l.Trim()) { Add-Line $l } }
Add-Line "total time: $mins minutes (expected: about 40 minutes)"
$failed = @($rows | Where-Object { $_.Verdict -eq 'FAIL' })
$invalid = @($rows | Where-Object { $_.Verdict -eq 'INVALID' })
$exitCode = 0
if ($rows.Count -eq 0 -or $failed.Count -gt 0) { Add-Line 'OVERALL: FAIL'; $exitCode = 1 }
elseif ($invalid.Count -gt 0) { Add-Line 'OVERALL: INVALID (a baseline did not fail: nothing is proven, this is NOT a pass)'; $exitCode = 3 }
else { Add-Line 'OVERALL: PASS' }
[System.IO.File]::WriteAllLines($combined, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Combined report written to $combined"
if (-not $NoPause) { Read-Host 'Press Enter to close' }
exit $exitCode
