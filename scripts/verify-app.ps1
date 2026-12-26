# Tries the tray app by itself, as a person would by hand, with the real driver and the real Internet, and writes
# verify-app-report.txt: Connect, the hint, Scan, Use, Apply, the connection test, measuring to the end and cancelled,
# General mode, the report, Quit in the middle. Twice: behind a simulated box, and on the line as it is.
# The clicks and the drawing are not part of it (karasu-dpi-preview shows those).
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify-app.ps1 [-NoPause] [-NoBuild]
# Builds the sim exe, re-launches itself elevated (UAC prompt). About 15 minutes, up to 400 MB of data.
# Quit Karasu DPI, other DPI tools and VPNs first. Settings, reports and "Start with Windows" of the installed app stay as they are.
param([switch]$Elevated, [switch]$NoPause, [switch]$NoBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\sim\release\karasu-dpi-cli.exe'
$report = Join-Path $root 'verify-app-report.txt'

if (-not $Elevated) {
    if (Get-Process -Name 'karasu-dpi' -ErrorAction SilentlyContinue) { Write-Host 'Karasu DPI is open. Quit it from its tray menu, then start this again.'; exit 2 }
    if (-not $NoBuild) {
        Push-Location $root
        try {
            Write-Host 'Building sim exe: cargo build --release --features sim --target-dir target\sim'
            & cargo build --release --features sim --target-dir target\sim --bin karasu-dpi-cli
            if ($LASTEXITCODE -ne 0) { Write-Host "BUILD FAILED (cargo exit $LASTEXITCODE)"; exit 2 }
        } finally { Pop-Location }
    }
    if (-not (Test-Path $exe)) { Write-Host "BUILD FAILED: missing $exe"; exit 2 }
    if (Test-Path $report) { Remove-Item $report -Force }
    try {
        $elevArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Elevated')
        if ($NoPause) { $elevArgs += '-NoPause' }
        $p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList $elevArgs
    } catch {
        Write-Host "Elevation failed or was cancelled: $($_.Exception.Message)"; exit 2
    }
    if (Test-Path $report) { Get-Content $report } else { Write-Host 'No report was written.'; exit 2 }
    exit $p.ExitCode
}

# ---------------- elevated part ----------------
$lines = New-Object System.Collections.Generic.List[string]
function Add-Line([string]$s) { $lines.Add($s); Write-Host $s }
$verdicts = New-Object System.Collections.Generic.List[object]
Add-Line "Karasu DPI, the app tried by itself  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Add-Line "exe: $exe"
if (Get-Process -Name 'karasu-dpi' -ErrorAction SilentlyContinue) {
    Add-Line '!! Karasu DPI is open; two at once would disturb each other. Quit it first.'
    $verdicts.Add([pscustomobject]@{ Run = 'start'; Verdict = 'FAIL'; Seconds = 0 })
} else {
    $runs = @(
        @{ Name = 'behind a simulated box'; Extra = '--sim-block discord.com,discord.gg,discordapp.com --sim-mode field-plain' },
        @{ Name = 'on the line as it is';   Extra = '' }
    )
    foreach ($run in $runs) {
        Add-Line ''
        Add-Line "=== $($run.Name) ==="
        # New each time, with a name nobody can prepare.
        $dir = Join-Path $env:SystemRoot ('Temp\karasu-drive-' + [Guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory $dir | Out-Null
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $psi = New-Object Diagnostics.ProcessStartInfo
        $psi.FileName = $exe; $psi.Arguments = "--cli --drive `"$dir`" $($run.Extra)"; $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
        $code = -1
        $proc = [Diagnostics.Process]::Start($psi)
        try {
            $err = $proc.StandardError.ReadToEndAsync()
            # Line by line, so that the window shows where it is.
            while ($null -ne ($l = $proc.StandardOutput.ReadLine())) {
                Add-Line "  $l"
                if ($sw.Elapsed.TotalMinutes -gt 20) { Add-Line '!! TIMED OUT (killed)'; break }
            }
            if ($proc.WaitForExit(30000)) { $code = $proc.ExitCode } else { $proc.Kill() }
            if ($err.Wait(3000)) { foreach ($l in ($err.Result -split "`r?`n")) { if ($l.Trim()) { Add-Line "  stderr: $l" } } }
        } finally {
            if (-not $proc.HasExited) { $proc.Kill() }
        }
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        $secs = [math]::Round($sw.Elapsed.TotalSeconds)
        $verdicts.Add([pscustomobject]@{ Run = $run.Name; Verdict = $(if ($code -eq 0) { 'PASS' } else { "FAIL (exit code $code)" }); Seconds = $secs })
    }
}
Add-Line ''
Add-Line '=== SUMMARY ==='
foreach ($v in $verdicts) { Add-Line "$($v.Verdict) | $($v.Run) | $($v.Seconds) s" }
$bad = @($verdicts | Where-Object { $_.Verdict -ne 'PASS' }).Count
Add-Line $(if ($bad) { 'OVERALL: FAIL' } else { 'OVERALL: PASS' })
[IO.File]::WriteAllLines($report, $lines.ToArray(), (New-Object Text.UTF8Encoding($false)))
Write-Host "Report written to $report"
if (-not $NoPause) { Read-Host 'Press Enter to close' }
exit ([int]($bad -gt 0))
