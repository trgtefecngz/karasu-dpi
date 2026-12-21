# Proves the self-healing supervisor on this PC against the local DPI simulator and writes
# verify-selfheal-report.txt.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify-selfheal.ps1
# Builds the sim exe, re-launches itself elevated (UAC prompt), runs the scenarios, prints the report.
# Needs internet access (discord.com, example.com) and curl.exe (ships with Windows 10/11).
# Total runtime is about 7.5 minutes.
# -NoPause skips the final "Press Enter" prompt, -NoBuild skips the cargo build (the sim exe must exist).
# scripts\verify-all.ps1 runs this script with -Elevated -NoPause after one build.
#
# Scenarios (all `--cli --auto --sim-block discord.com ...`, the CLI stops itself with --run-ms):
#   a. first-segment from the start: Active with a strategy within 90 s.
#   d. (runs right after a) the cache is kept: Active again, no slower, cached strategy tried first.
#   b. first-segment, switched to strict after Active: a different strategy within 120 s..
#   c. switched to strict-drop after Active (see the note in the report): a different strategy within 120 s; FAIL "not meaningful" when the chosen strategy survives strict-drop.
#
# Scenarios a-d run as the app's default: `--mode targeted --dns cloudflare` (secure DNS, so the DNS interceptor teaches the engine
# the target IPs), and the Windows DNS cache is flushed right before each start (cached names never reach the interceptor).
# Auto judges a host by a normal TLS probe AND a browser-sized (1.7 KB, name in segment 2) hello. The strategy chosen
# first under first-segment is split-sni; `strict` defeats it (its first piece is a hello fragment), so the reselect is needed,
# and the next candidate, disorder, passes strict. This chain is pinned offline by the sim test
# targeted_known_ip_chain_first_segment_then_strict (small and large hello, strict and strict-drop). Without a known target IP the
# engine would leave segment 1 of the large hello alone and `strict` (which blocks any hello fragment) would block it.
#   e. no simulator: outcome NotBlocked, example.com opens.
#   f. after everything stopped: discord.com and example.com open with no engine.
# Real traffic: a background loop runs `curl.exe https://discord.com` every 2 s (a new connection each time);
# its resets and retransmits are what the supervisor notices.
param([switch]$Elevated, [switch]$NoPause, [switch]$NoBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\sim\release\karasu-dpi-cli.exe'
$report = Join-Path $root 'verify-selfheal-report.txt'
$dataDir = Join-Path $env:ProgramData 'KarasuDPI'
$cachePath = Join-Path $dataDir 'cache.toml'
$logDir = Join-Path $dataDir 'logs'
$StepSlackMs = 30000      # a step may take --run-ms plus this much before it is killed
$SwitchAfterMs = 25000    # when the simulator changes mode, counted from its start
$ReselectLimitS = 120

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

# Runs the exe with a timeout (kills it on expiry). Returns @{ Code; Out; TimedOut; Seconds }.
function Invoke-Exe([string[]]$ArgList, [int]$TimeoutMs) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = ($ArgList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $root
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proc = [System.Diagnostics.Process]::Start($psi)
    $so = $proc.StandardOutput.ReadToEndAsync()
    $se = $proc.StandardError.ReadToEndAsync()
    $timedOut = $false
    if (-not $proc.WaitForExit($TimeoutMs)) {
        $timedOut = $true
        try { $proc.Kill() } catch {}
        $proc.WaitForExit(5000) | Out-Null
    }
    $out = ''
    try { if ($so.Wait(3000)) { $out += $so.Result } } catch {}
    try { if ($se.Wait(3000)) { $out += $se.Result } } catch {}
    $code = if ($timedOut) { -1 } else { $proc.ExitCode }
    return @{ Code = $code; Out = $out; TimedOut = $timedOut; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
}

function Add-Summary([string]$step, [string]$expected, [string]$actual, [bool]$pass) {
    $summary.Add([pscustomobject]@{ Step = $step; Expected = $expected; Actual = $actual; Verdict = $(if ($pass) { 'PASS' } else { 'FAIL' }) })
}

# ---- log helpers: the engine's own log is the evidence for what the selection did ----
function Get-LogMark {
    $f = Get-ChildItem $logDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($f) { return @{ Path = $f.FullName; Len = $f.Length } }
    return @{ Path = $null; Len = 0 }
}
function Read-LogSince($mark) {
    $f = Get-ChildItem $logDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $f) { return '' }
    $start = 0
    if ($mark.Path -eq $f.FullName) { $start = $mark.Len }
    $fs = [System.IO.File]::Open($f.FullName, 'Open', 'Read', 'ReadWrite')
    try {
        if ($start -gt $fs.Length) { $start = 0 }
        $fs.Seek($start, 'Begin') | Out-Null
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        return $sr.ReadToEnd()
    } finally { $fs.Dispose() }
}

function Remove-Cache { if (Test-Path $cachePath) { Remove-Item $cachePath -Force } }

# The user's cache is backed up before the first scenario and put back in `finally` (the scenarios delete it).
$cacheBackup = Join-Path $dataDir 'cache.toml.selfheal-backup'
$cacheExisted = $false
function Backup-Cache {
    if (Test-Path $cachePath) {
        Copy-Item $cachePath $cacheBackup -Force -ErrorAction Stop
        $script:cacheExisted = $true
    }
}
function Restore-Cache {
    try {
        if ($script:cacheExisted -and (Test-Path $cacheBackup)) {
            Copy-Item $cacheBackup $cachePath -Force -ErrorAction Stop
            Remove-Item $cacheBackup -Force -ErrorAction SilentlyContinue
            Add-Line "    cache restored from $cacheBackup"
        } elseif (-not $script:cacheExisted -and (Test-Path $cachePath)) {
            Remove-Item $cachePath -Force -ErrorAction Stop
        }
    } catch {
        Add-Line "!! could not restore the cache: $($_.Exception.Message) (backup kept at $cacheBackup)"
    }
}

# ---- real traffic ----
$trafficJob = $null
function Start-Traffic {
    $script:trafficJob = Start-Job -ScriptBlock {
        while ($true) {
            & curl.exe -s -o NUL --max-time 4 https://discord.com 2>$null
            Start-Sleep -Seconds 2
        }
    }
}
function Stop-Traffic {
    if ($script:trafficJob) {
        Stop-Job $script:trafficJob -ErrorAction SilentlyContinue
        Remove-Job $script:trafficJob -Force -ErrorAction SilentlyContinue
        $script:trafficJob = $null
    }
}

# ---- parsing of the CLI output (t_ms = milliseconds since the process started) ----
function Get-AutoEvents([string]$out) {
    $ev = @()
    foreach ($m in [regex]::Matches($out, 'auto: state=(\S+) strategy=(\S+) t_ms=(\d+)')) {
        $ev += [pscustomobject]@{ State = $m.Groups[1].Value; Strategy = $m.Groups[2].Value; T = [int64]$m.Groups[3].Value }
    }
    return , $ev
}
function Get-SimEvents([string]$out) {
    $ev = @()
    foreach ($m in [regex]::Matches($out, 'sim: mode=(\S+) t_ms=(\d+)')) {
        $ev += [pscustomobject]@{ Mode = $m.Groups[1].Value; T = [int64]$m.Groups[2].Value }
    }
    return , $ev
}
function Show-Events($auto, $sim) {
    foreach ($s in $sim) { Add-Line ("    t={0,7:N1}s  sim mode -> {1}" -f ($s.T / 1000), $s.Mode) }
    foreach ($a in $auto) { Add-Line ("    t={0,7:N1}s  state={1} strategy={2}" -f ($a.T / 1000), $a.State, $a.Strategy) }
}

# Runs one supervised scenario. Returns the parsed events and the log text written meanwhile.
function Invoke-Scenario([string]$title, [string[]]$ArgList, [int]$RunMs) {
    Add-Line ''
    Add-Line "=== $title ==="
    Add-Line ("> karasu-dpi-cli.exe " + ($ArgList -join ' '))
    & ipconfig.exe /flushdns 2>&1 | Out-Null   # cached names would never reach the DNS interceptor
    $mark = Get-LogMark
    $r = Invoke-Exe $ArgList ($RunMs + $StepSlackMs)
    $log = Read-LogSince $mark
    if ($r.TimedOut) { Add-Line "!! TIMED OUT after $(($RunMs + $StepSlackMs) / 1000) s (killed; the clean stop path did not finish)" }
    Add-Line "    exit code: $($r.Code), took $($r.Seconds) s"
    $auto = Get-AutoEvents $r.Out
    $sim = Get-SimEvents $r.Out
    Show-Events $auto $sim
    foreach ($l in ($r.Out -split "`r?`n")) { if ($l -match 'stopping|error') { Add-Line "    $l" } }
    return @{ R = $r; Auto = $auto; Sim = $sim; Log = $log }
}

function Test-CleanExit($s) { return (-not $s.R.TimedOut) -and ($s.R.Code -eq 0) -and ($s.R.Out -match 'stopping') }

# ---- scenario b/c: a mode switch after Active ----
function Test-Switch([string]$id, [string]$switchTo) {
    Remove-Cache
    $runMs = $SwitchAfterMs + ($ReselectLimitS + 2) * 1000
    $s = Invoke-Scenario "$id. first-segment, switching to $switchTo after $($SwitchAfterMs / 1000) s" `
        @('--cli', '--auto', '--mode', 'targeted', '--dns', 'cloudflare', '--sim-block', 'discord.com', '--sim-mode', 'first-segment', '--sim-switch-to', $switchTo, '--sim-switch-after-ms', "$SwitchAfterMs", '--run-ms', "$runMs") $runMs
    $name = "$id. switch to $switchTo"
    $sw = @($s.Sim | Where-Object { $_.Mode -eq $switchTo }) | Select-Object -First 1
    if (-not $sw) { Add-Summary $name 'mode switch happened' 'no switch line' $false; return }
    $pre = @($s.Auto | Where-Object { $_.T -lt $sw.T -and $_.State -eq 'active' }) | Select-Object -Last 1
    if (-not $pre) { Add-Summary $name "Active before the switch (<= $($SwitchAfterMs / 1000) s)" 'never Active before the switch' $false; return }
    $post = @($s.Auto | Where-Object { $_.T -gt $sw.T -and $_.State -eq 'active' -and $_.Strategy -ne $pre.Strategy }) | Select-Object -First 1
    $left = @($s.Auto | Where-Object { $_.T -gt $sw.T -and $_.State -ne 'active' }) | Select-Object -First 1
    $clean = Test-CleanExit $s
    $cleanText = if ($clean) { 'clean stop' } else { 'NO clean stop' }
    if ($post) {
        $secs = [math]::Round(($post.T - $sw.T) / 1000, 1)
        Add-Line "    measured: $secs s from the switch to Active with $($post.Strategy) (was $($pre.Strategy))"
        Add-Summary $name "different strategy within $ReselectLimitS s" "$($pre.Strategy) -> $($post.Strategy) in $secs s, $cleanText" (($secs -le $ReselectLimitS) -and $clean)
    } elseif (-not $left) {
        Add-Line "    scenario not meaningful: $($pre.Strategy) survives $switchTo"
        Add-Summary $name "reselect to a different strategy" "not meaningful: $($pre.Strategy) survived the switch" $false
    } else {
        Add-Summary $name "different strategy within $ReselectLimitS s" "left Active at $([math]::Round(($left.T - $sw.T) / 1000, 1)) s, no new Active, $cleanText" $false
    }
}

$backupOk = $true
try { Backup-Cache } catch { $backupOk = $false; Add-Line "!! cannot back up the cache: $($_.Exception.Message); no scenario runs" }
try {
    Add-Line "Karasu DPI self-heal verification  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Add-Line "exe: $exe"
    if (-not $backupOk) { throw 'cache backup failed' }
    if (-not (Test-Path $exe)) { throw "Missing $exe" }
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { throw 'curl.exe not found' }

    # Pre-check, same idea as verify-strategies.ps1
    Add-Line ''
    Add-Line '=== 0. Pre-check: other WinDivert users ==='
    $sc = (& sc.exe query WinDivert 2>&1 | Out-String)
    $state = [regex]::Match($sc, 'STATE\s*:\s*\d+\s+(\w+)')
    if ($state.Success) { Add-Line "    WinDivert service state: $($state.Groups[1].Value)" } else { Add-Line '    WinDivert service: not installed / not loaded' }
    $others = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like '*dpi*' -and $_.ProcessName -ne 'karasu-dpi-cli' })
    foreach ($o in $others) { Add-Line "    WARNING: other process: $($o.ProcessName) (pid $($o.Id)); results may be affected" }

    Start-Traffic
    Add-Line '    background traffic started (curl https://discord.com every 2 s)'

    # a. first-segment from the start
    Remove-Cache
    $a = Invoke-Scenario 'a. first-segment from the start' `
        @('--cli', '--auto', '--mode', 'targeted', '--dns', 'cloudflare', '--sim-block', 'discord.com', '--sim-mode', 'first-segment', '--run-ms', '92000') 92000
    $aAct = @($a.Auto | Where-Object { $_.State -eq 'active' }) | Select-Object -First 1
    $aClean = Test-CleanExit $a
    if ($aAct) {
        Add-Summary 'a. first-segment: Active' 'Active with a strategy within 90 s' "$($aAct.Strategy) after $([math]::Round($aAct.T / 1000, 1)) s, $(if ($aClean) { 'clean stop' } else { 'NO clean stop' })" (($aAct.T -le 90000) -and $aAct.Strategy -ne 'none' -and $aClean)
    } else { Add-Summary 'a. first-segment: Active' 'Active with a strategy within 90 s' 'never Active' $false }

    # d. the same again, cache kept
    $mark = Get-LogMark
    $d = Invoke-Scenario 'd. cache kept, same setup again' `
        @('--cli', '--auto', '--mode', 'targeted', '--dns', 'cloudflare', '--sim-block', 'discord.com', '--sim-mode', 'first-segment', '--run-ms', '30000') 30000
    $dAct = @($d.Auto | Where-Object { $_.State -eq 'active' }) | Select-Object -First 1
    $cached = [regex]::Match($d.Log, 'cached strategy (\S+) still works')
    $others = [regex]::Matches($d.Log, 'strategy \S+ opens \d+ of|no longer works').Count
    if ($cached.Success) { Add-Line "    log: cached strategy $($cached.Groups[1].Value) was tried first and worked" } else { Add-Line '    log: no "cached strategy ... still works" line' }
    if ($aAct -and $dAct) {
        $dClean = Test-CleanExit $d
        $faster = $dAct.T -le $aAct.T
        $txt = "Active after $([math]::Round($dAct.T / 1000, 1)) s (first run $([math]::Round($aAct.T / 1000, 1)) s); cached=" + $(if ($cached.Success) { $cached.Groups[1].Value } else { 'no' }) + "; other steps=$others"
        Add-Summary 'd. cache: tried first, not slower' 'cached strategy tried first, Active no later than run a' $txt ($cached.Success -and $faster -and $dClean -and $dAct.Strategy -eq $aAct.Strategy)
    } else { Add-Summary 'd. cache: tried first, not slower' 'cached strategy tried first' 'a run was never Active' $false }

    # b. strict after Active
    Test-Switch 'b' 'strict'

    # c. drop. `drop` uses the same first-segment rule as before, so it cannot defeat a strategy that was
    # chosen under first-segment (unit-tested: drop defeats exactly what first-segment defeats; only the
    # symptom differs, no RST). To make the scenario meaningful it is combined with strict: strict-drop.
    Add-Line ''
    Add-Line '=== c. note ==='
    Add-Line '    `drop` decides on the same first segment as first-segment, so it cannot defeat the strategy chosen in first-segment mode.'
    Add-Line '    Scenario c therefore switches to `strict-drop` (strict rule, silent drop, retransmits dropped too).'
    Test-Switch 'c' 'strict-drop'

    # e. no simulator
    Remove-Cache
    $mark = Get-LogMark
    $eRun = Invoke-Exe @('--cli', '--auto', '--probe', 'example.com') 60000
    Add-Line ''
    Add-Line '=== e. no simulator: NotBlocked ==='
    Add-Line '> karasu-dpi-cli.exe --cli --auto --probe example.com'
    foreach ($l in ($eRun.Out -split "`r?`n")) { if ($l.Trim()) { Add-Line "    $l" } }
    Add-Line "    exit code: $($eRun.Code), took $($eRun.Seconds) s"
    $outcome = [regex]::Match($eRun.Out, 'outcome=(\S+)')
    $exRes = [regex]::Match($eRun.Out, 'host=example\.com\s+result=(\S+)')
    $eOk = (-not $eRun.TimedOut) -and $outcome.Success -and ($outcome.Groups[1].Value -eq 'not-blocked') -and $exRes.Success -and ($exRes.Groups[1].Value -eq 'Ok')
    Add-Summary 'e. no sim' 'outcome=not-blocked, example.com=Ok' ("outcome=" + $(if ($outcome.Success) { $outcome.Groups[1].Value } else { 'missing' }) + " example.com=" + $(if ($exRes.Success) { $exRes.Groups[1].Value } else { 'missing' })) $eOk

    # f. clean end
    Stop-Traffic
    Start-Sleep -Seconds 1
    Add-Line ''
    Add-Line '=== f. clean end: no engine, no simulator ==='
    $left = @(Get-Process -Name 'karasu-dpi-cli' -ErrorAction SilentlyContinue)
    Add-Line "    karasu-dpi processes left: $($left.Count)"
    $fParts = @(); $fOk = ($left.Count -eq 0)
    foreach ($h in @('discord.com', 'example.com')) {
        $code = (& curl.exe -s -o NUL --max-time 10 -w '%{http_code}' "https://$h" 2>$null)
        $exit = $LASTEXITCODE
        $open = ($exit -eq 0) -and ($code -match '^[1-5]\d\d$')
        Add-Line "    $h -> curl exit $exit, http $code"
        $fParts += "$h=$(if ($open) { 'open' } else { 'BLOCKED' })"
        if (-not $open) { $fOk = $false }
    }
    Add-Summary 'f. clean end' 'no engine; both hosts open' (($fParts -join ' ') + ", processes=$($left.Count)") $fOk
} catch {
    Add-Line ''
    Add-Line "!! SCRIPT ERROR: $($_.Exception.Message)"
    Add-Summary 'script' 'no error' $_.Exception.Message $false
} finally {
    Stop-Traffic
    Restore-Cache
}

# Summary (sorted by scenario letter)
$allPass = ($summary.Count -gt 0) -and (@($summary | Where-Object { $_.Verdict -ne 'PASS' }).Count -eq 0)
Add-Line ''
Add-Line '=== SUMMARY ==='
$table = ($summary | Sort-Object Step | Format-Table -AutoSize -Wrap | Out-String -Width 220)
foreach ($l in ($table -split "`r?`n")) { if ($l.Trim()) { Add-Line $l } }
Add-Line $(if ($allPass) { 'OVERALL: PASS' } else { 'OVERALL: FAIL' })
[System.IO.File]::WriteAllLines($report, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Report written to $report"
if (-not $NoPause) { Read-Host 'Press Enter to close' }
exit $(if ($allPass) { 0 } else { 1 })
