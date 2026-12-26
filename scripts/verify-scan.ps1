# Runs the Scan of the app with the real driver and writes verify-scan-report.txt:
#   1. against every simulated box: is it known for what it is, and do the right methods open the site?
#   2. ordinary sites on several kinds of servers (Microsoft, Google, Cloudflare, Fastly, GitHub, a Windows server) under every method, no
#      simulator: does a method break one? `overlap-reversed` may (Windows servers keep the wrong byte); that is noted, not failed.
#   3. after everything stopped: ordinary sites open.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify-scan.ps1 [-NoPause] [-NoBuild]
# Builds the sim exe, re-launches itself elevated (UAC prompt). About 7 minutes. scripts\verify-all.ps1 runs it with
# -Elevated -NoPause after one build. The expected answers are those of src/sim/dpi_test.rs.
param([switch]$Elevated, [switch]$NoPause, [switch]$NoBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\sim\release\karasu-dpi-cli.exe'
$report = Join-Path $root 'verify-scan-report.txt'

if (-not $Elevated) {
    if (-not $NoBuild) {
        Push-Location $root
        try {
            Write-Host 'Building sim exe: cargo build --release --features sim --target-dir target\sim'
            & cargo build --release --features sim --target-dir target\sim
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
    if (Test-Path $report) { Get-Content $report } else { Write-Host 'No report was written.' }
    exit $p.ExitCode
}

# ---------------- elevated part ----------------
$lines = New-Object System.Collections.Generic.List[string]
$summary = New-Object System.Collections.Generic.List[object]
function Add-Line([string]$s) { $lines.Add($s); Write-Host $s }
function Add-Summary([string]$step, [string]$expected, [string]$actual, [bool]$pass) {
    $summary.Add([pscustomobject]@{ Step = $step; Expected = $expected; Actual = $actual; Verdict = $(if ($pass) { 'PASS' } else { 'FAIL' }) })
}

function Invoke-Scan([string]$title, [string[]]$ArgList, [int]$TimeoutMs) {
    Add-Line ''
    Add-Line "=== $title ==="
    Add-Line ('> karasu-dpi-cli.exe ' + ($ArgList -join ' '))
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe; $psi.Arguments = $ArgList -join ' '; $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true; $psi.WorkingDirectory = $root
    $proc = [System.Diagnostics.Process]::Start($psi)
    $so = $proc.StandardOutput.ReadToEndAsync(); $se = $proc.StandardError.ReadToEndAsync()
    $code = -1
    if ($proc.WaitForExit($TimeoutMs)) { $code = $proc.ExitCode } else { try { $proc.Kill() } catch {}; $proc.WaitForExit(5000) | Out-Null; Add-Line '!! TIMED OUT (killed)' }
    $out = ''
    try { if ($so.Wait(3000)) { $out += $so.Result } } catch {}
    try { if ($se.Wait(3000)) { $out += $se.Result } } catch {}
    foreach ($l in ($out -split "`r?`n")) { if ($l.Trim() -and ($l -notmatch '^\[\d+/\d+\]')) { Add-Line "    $l" } }
    Add-Line "    exit code: $code"
    return @{ Code = $code; Out = $out }
}

# "3/2" = sites opened by the small and by the browser-sized message, in both rounds.
function Get-Row([string]$out, [string]$method) {
    $m = [regex]::Match($out, "(?m)^$([regex]::Escape($method)) +rounds=(\d+) small=(\d+) browser=(\d+)")
    if ($m.Success) { return "$($m.Groups[2].Value)/$($m.Groups[3].Value)" } else { return 'missing' }
}

# A full Scan ends by itself, within two minutes, with two rounds of all ten methods and of the line without one.
function Get-Shortfall($r) {
    $out = @()
    if ($r.Code -ne 0) { $out += "exit=$($r.Code)" }
    if ($r.Out -notmatch '(?m)^Ended: +complete') { $out += 'not-complete' }
    $rows = @([regex]::Matches($r.Out, '(?m) rounds=2 ')).Count
    if ($rows -ne 11) { $out += "rows-with-two-rounds=$rows" }
    $ms = [regex]::Match($r.Out, 'took_ms=(\d+)')
    if (-not $ms.Success -or [int]$ms.Groups[1].Value -gt 120000) { $out += "took_ms=$($ms.Groups[1].Value)" }
    return $out
}

# Answers in the order split-sni split1 disorder fake-ttl fake-bad-sum fake-seq two-records (o passes, x cut); the hop (the simulator
# stands before the first router); what some methods must do to the one site ("1/1" opens it, "0/0" does not).
$boxes = @(
    @{ Mode = 'first-segment';      Plain = 'reset';   Row = 'ooooooo'; Hop = '1' },
    @{ Mode = 'any-segment';        Plain = 'reset';   Row = 'oxoxxoo'; Hop = '1' },
    @{ Mode = 'strict';             Plain = 'reset';   Row = 'xxooooo'; Hop = '1' },
    @{ Mode = 'drop';               Plain = 'silence'; Row = 'ooooooo'; Hop = 'not-asked' },
    @{ Mode = 'strict-drop';        Plain = 'silence'; Row = 'xxooooo'; Hop = 'not-asked' },
    @{ Mode = 'field-plain';        Plain = 'reset';   Row = 'xxxooox'; Hop = '1';             Open = @('fake-ttl-split', 'fake-ttl', 'fake-bad-sum', 'overlap', 'fake-seq', 'fake-copy'); Shut = @('split-sni', 'disorder') },
    @{ Mode = 'field-superonline';  Plain = 'reset';   Row = 'xoxoxox'; Hop = '1';             Open = @('fake-ttl-split', 'fake-ttl', 'overlap', 'fake-seq', 'fake-copy'); Shut = @('fake-bad-sum') },
    @{ Mode = 'field-no-ttl';       Plain = 'reset';   Row = 'xxxxxox'; Hop = 'none-answered'; Open = @('overlap', 'fake-seq'); Shut = @('fake-ttl', 'fake-ttl-split', 'fake-bad-sum', 'fake-copy') },
    @{ Mode = 'field-window';       Plain = 'reset';   Row = 'xxxoxxx'; Hop = '1';             Open = @('fake-ttl-split', 'fake-ttl', 'fake-copy'); Shut = @('overlap', 'fake-seq', 'fake-bad-sum') },
    @{ Mode = 'field-no-decoys';    Plain = 'reset';   Row = 'xxxxxxx'; Hop = 'none-answered'; Open = @('overlap-reversed'); Shut = @('overlap', 'fake-ttl', 'fake-seq') },
    @{ Mode = 'field-first-record'; Plain = 'reset';   Row = 'xxxxxxo'; Hop = 'none-answered'; Open = @('overlap-reversed'); Shut = @('overlap', 'fake-ttl', 'fake-seq') }
)
$asked = @('split-sni', 'split1', 'disorder', 'fake-ttl', 'fake-bad-sum', 'fake-seq', 'two-records')

try {
    Add-Line "Karasu DPI scan verification  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Add-Line "exe: $exe"
    if (-not (Test-Path $exe)) { throw "Missing $exe" }
    $others = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like '*dpi*' -and $_.ProcessName -ne 'karasu-dpi-cli' })
    foreach ($o in $others) { Add-Line "    WARNING: other process: $($o.ProcessName) (pid $($o.Id)); results may be affected" }

    foreach ($b in $boxes) {
        # The older boxes: only the questions. The ones that follow the reports: every method as well.
        $full = $null -ne $b.Open
        $scanArgs = @('--cli', '--scan', '--mode', 'targeted', '--dns', 'cloudflare', '--scan-site', 'pastebin.com', '--sim-block', 'pastebin.com', '--sim-mode', $b.Mode)
        if (-not $full) { $scanArgs += @('--scan-limit-s', '30') }
        & ipconfig.exe /flushdns | Out-Null
        $r = Invoke-Scan "box $($b.Mode)" $scanArgs 140000
        $box = [regex]::Match($r.Out, '(?m)^Box: +(plain=.*)$').Groups[1].Value
        $row = ''
        foreach ($a in $asked) {
            $v = [regex]::Match($box, "(?:^| )$a=(\S+)").Groups[1].Value
            $row += $(if ($v -eq 'passes') { 'o' } elseif ($v -eq 'cut') { 'x' } else { '?' })
        }
        $plain = [regex]::Match($box, 'plain=(\S+)').Groups[1].Value
        $hop = [regex]::Match($box, ' hop=(\S+)').Groups[1].Value
        Add-Summary "$($b.Mode): known" "$($b.Plain) $($b.Row) hop=$($b.Hop)" "$plain $row hop=$hop" (($plain -eq $b.Plain) -and ($row -eq $b.Row) -and ($hop -eq $b.Hop))
        if ($full) {
            $wrong = @()
            foreach ($m in $b.Open) { $got = Get-Row $r.Out $m; if ($got -ne '1/1') { $wrong += "$m=$got" } }
            foreach ($m in $b.Shut) { $got = Get-Row $r.Out $m; if ($got -ne '0/0') { $wrong += "$m=$got" } }
            $base = Get-Row $r.Out 'without'
            if ($base -ne '0/0') { $wrong += "without=$base" }
            $wrong += @(Get-Shortfall $r)
            Add-Summary "$($b.Mode): methods" "open: $($b.Open -join ','); not: $($b.Shut -join ',')" $(if ($wrong) { "wrong: $($wrong -join ' ')" } else { 'as expected' }) (-not $wrong)
        }
    }

    # iis.net runs on a Windows server: the witness for overlap-reversed.
    $ordinary = @('microsoft.com', 'google.com', 'cloudflare.com', 'fastly.com', 'github.com', 'iis.net')
    $scanArgs = @('--cli', '--scan', '--mode', 'targeted', '--dns', 'cloudflare')
    foreach ($h in $ordinary) { $scanArgs += @('--scan-site', $h) }
    $r = Invoke-Scan 'ordinary sites, no simulator' $scanArgs 140000
    $base = Get-Row $r.Out 'without'
    $short = @(Get-Shortfall $r)
    Add-Summary 'ordinary sites without a method' '6/6' "$base $($short -join ' ')" (($base -eq '6/6') -and -not $short)
    foreach ($m in @('fake-ttl-split', 'fake-ttl', 'fake-bad-sum', 'split1', 'disorder', 'split-sni', 'overlap', 'fake-seq', 'overlap-reversed', 'fake-copy')) {
        $got = Get-Row $r.Out $m
        if ($m -eq 'overlap-reversed') { Add-Summary "ordinary sites, $m" '6/6, or fewer (Windows servers)' $got ($got -ne 'missing') }
        else { Add-Summary "ordinary sites, $m" $base $got ($got -eq $base) }
    }

    Add-Line ''
    Add-Line '=== after everything stopped ==='
    $left = @(Get-Process -Name 'karasu-dpi-cli' -ErrorAction SilentlyContinue).Count
    $open = 0
    foreach ($h in @('pastebin.com', 'example.com')) {
        & curl.exe -s -o NUL --max-time 10 "https://$h" 2>$null
        if ($LASTEXITCODE -eq 0) { $open++ }
    }
    Add-Summary 'clean end' 'no process left, 2 of 2 open' "$left processes, $open of 2 open" (($left -eq 0) -and ($open -eq 2))
} catch {
    Add-Line ''
    Add-Line "!! SCRIPT ERROR: $($_.Exception.Message)"
    Add-Summary 'script' 'no error' $_.Exception.Message $false
}

$allPass = ($summary.Count -gt 0) -and (@($summary | Where-Object { $_.Verdict -ne 'PASS' }).Count -eq 0)
Add-Line ''
Add-Line '=== SUMMARY ==='
$table = ($summary | Format-Table -AutoSize -Wrap | Out-String -Width 220)
foreach ($l in ($table -split "`r?`n")) { if ($l.Trim()) { Add-Line $l } }
Add-Line $(if ($allPass) { 'OVERALL: PASS' } else { 'OVERALL: FAIL' })
[System.IO.File]::WriteAllLines($report, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Report written to $report"
if (-not $NoPause) { Read-Host 'Press Enter to close' }
exit $(if ($allPass) { 0 } else { 1 })
