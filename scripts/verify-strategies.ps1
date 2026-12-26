# Verifies every bypass strategy against the local DPI simulator and writes verify-report.txt.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify-strategies.ps1
# Add -OnlyDns to run only the conclusive DoH interception check (step 6c).
# -NoPause skips the final "Press Enter" prompt, -NoBuild skips the cargo build (the sim exe must exist).
# scripts\verify-all.ps1 runs this script with -Elevated -NoPause after one build.
# Builds the sim exe, re-launches itself elevated (UAC prompt), runs all steps, prints the report.
param([switch]$Elevated, [switch]$OnlyDns, [switch]$NoPause, [switch]$NoBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\sim\release\karasu-dpi-cli.exe'
$report = Join-Path $root 'verify-report.txt'
$StepTimeoutMs = 30000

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
        if ($OnlyDns) { $elevArgs += '-OnlyDns' }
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

# Runs the exe with a timeout (kills it on expiry). Returns @{ Code; Out; TimedOut }.
function Invoke-Exe([string[]]$ArgList, [int]$TimeoutMs = $StepTimeoutMs) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = ($ArgList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.WorkingDirectory = $root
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
    return @{ Code = $code; Out = $out; TimedOut = $timedOut }
}

function Show-Run([string]$title, $r, [string[]]$ArgList) {
    Add-Line ''
    Add-Line "=== $title ==="
    Add-Line ("> karasu-dpi-cli.exe " + ($ArgList -join ' '))
    if ($r.TimedOut) { Add-Line "!! TIMED OUT after $($StepTimeoutMs / 1000) s (killed)" }
    foreach ($l in ($r.Out -split "`r?`n")) { if ($l.Trim()) { Add-Line "    $l" } }
    Add-Line "    exit code: $($r.Code)"
}

function Get-ProbeResult([string]$out, [string]$hostName) {
    $m = [regex]::Match($out, 'host=' + [regex]::Escape($hostName) + '\s+result=(\S+)')
    if ($m.Success) { return $m.Groups[1].Value } else { return 'missing' }
}


# Why a probe host did not return Ok, in words (the probe line only carries the class).
function Get-ResultMeaning([string]$res) {
    switch ($res) {
        'TlsError' { 'the TCP connection worked but the TLS handshake failed or the answer was wrong: a decoy packet that reached the server and corrupted the stream, for example' }
        'BadCert'  { 'someone answered with a certificate that is not valid for the host: a block page, or a fault of the site' }
        'Reset'    { 'the connection was reset (a DPI, or the server)' }
        'Timeout'  { 'connected, but no answer in time (a silent drop)' }
        'NoConnect' { 'no connection at all (address blocked, server down, or no route)' }
        'DnsFail'  { 'the name did not resolve' }
        'missing'  { 'no result line in the output (the run did not get that far)' }
        default    { $res }
    }
}

# For a failed host: the reply TTL of one ping gives the distance the engine uses for the TTL of its decoys.
# Mirrors plan::decoy_ttl in src/engine/plan.rs (informational only; the engine decides by itself).
function Get-DecoyNote([string]$hostName) {
    try {
        $o = (& ping.exe -n 1 -4 -w 2000 $hostName 2>&1 | Out-String)
        $m = [regex]::Match($o, 'TTL=(\d+)')
        if (-not $m.Success) { return "ping $hostName : no reply TTL available" }
        $ttl = [int]$m.Groups[1].Value
        $init = 255; foreach ($i in 64, 128, 255) { if ($i -ge $ttl) { $init = $i; break } }
        $hops = $init - $ttl
        if ($hops -le 3) { return "ping $hostName : reply TTL=$ttl, about $hops hops (the return path): too near for a decoy, the engine sends none" }
        $dec = [Math]::Min(10, [Math]::Max(3, $hops - (2 + [Math]::Floor($hops / 4))))
        return "ping $hostName : reply TTL=$ttl, about $hops hops (the RETURN path: the forward path may be shorter); decoy TTL used: $dec. A decoy with a TTL at or above the real forward distance reaches the server and breaks the connection."
    } catch { return "ping $hostName : failed ($($_.Exception.Message))" }
}
function Add-Summary([string]$step, [string]$expected, [string]$actual, [bool]$pass) {
    $summary.Add([pscustomobject]@{ Step = $step; Expected = $expected; Actual = $actual; Verdict = $(if ($pass) { 'PASS' } else { 'FAIL' }) })
}

# Runs one probe step and checks that each host's result is in the allowed set.
function Test-Step([string]$name, [string[]]$ArgList, [hashtable]$Expect, [string]$ExpectText, [scriptblock]$Extra) {
    $r = Invoke-Exe $ArgList
    Show-Run $name $r $ArgList
    $parts = @(); $ok = -not $r.TimedOut
    foreach ($h in $Expect.Keys) {
        $res = Get-ProbeResult $r.Out $h
        $parts += "$h=$res"
        if ($Expect[$h] -notcontains $res) { $ok = $false }
    }
    if ($Extra) {
        $e = & $Extra $r.Out
        $parts += $e.Text
        if (-not $e.Ok) { $ok = $false }
    }
    # The reason an ordinary host (example.com) failed, when there is one.
    foreach ($h in $Expect.Keys) {
        if ($h -ne 'example.com') { continue }
        $res = Get-ProbeResult $r.Out $h
        if ($Expect[$h] -notcontains $res) {
            Add-Line "    example.com failed: result=$res = $(Get-ResultMeaning $res)"
            Add-Line "    $(Get-DecoyNote $h)"
            $st = [regex]::Match($r.Out, 'stats: engine modified=(\d+).*?errors=(\d+)')
            if ($st.Success) { Add-Line "    engine: modified=$($st.Groups[1].Value) errors=$($st.Groups[2].Value) (a modified hello with a short-TTL decoy points at the decoy)" }
        }
    }
    if ($r.TimedOut) { $parts += 'TIMEOUT' }
    Add-Summary $name $ExpectText ($parts -join ' ') $ok
}

try {
    Add-Line "Karasu DPI strategy verification  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Add-Line "exe: $exe"
    if (-not (Test-Path $exe)) { throw "Missing $exe" }

    # 0. Pre-check
    Add-Line ''
    Add-Line '=== 0. Pre-check: other WinDivert users ==='
    $warn = $false
    $sc = (& sc.exe query WinDivert 2>&1 | Out-String)
    $state = [regex]::Match($sc, 'STATE\s*:\s*\d+\s+(\w+)')
    if ($state.Success) {
        Add-Line "    WinDivert service state: $($state.Groups[1].Value)"
        if ($state.Groups[1].Value -eq 'RUNNING') { $warn = $true; Add-Line '    WARNING: the WinDivert driver is already loaded; another WinDivert user may be active.' }
    } else { Add-Line '    WinDivert service: not installed / not loaded' }
    $others = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like '*dpi*' -and $_.ProcessName -ne 'karasu-dpi-cli' })
    foreach ($o in $others) { $warn = $true; Add-Line "    WARNING: other process: $($o.ProcessName) (pid $($o.Id))" }
    if (-not $warn) { Add-Line '    no conflicts found' } else { Add-Line '    continuing anyway; results may be affected' }

    if (-not $OnlyDns) {
    # 1. Baseline
    Test-Step '1. baseline (sim blocks discord.com, no engine)' @('--cli', '--sim-block', 'discord.com', '--probe', 'discord.com') `
        @{ 'discord.com' = @('Reset', 'Timeout') } 'discord.com=Reset|Timeout'

    # 2. Control
    Test-Step '2. control (no sim, no engine)' @('--cli', '--probe', 'example.com') `
        @{ 'example.com' = @('Ok') } 'example.com=Ok'

    $strategies = @('split1', 'split-sni', 'disorder', 'fake-ttl', 'fake-bad-sum', 'fake-ttl-split', 'overlap', 'fake-seq', 'overlap-reversed', 'fake-copy')
    $n = 3
    foreach ($mode in @('targeted', 'general')) {
        foreach ($s in $strategies) {
            Test-Step "$n. $s / $mode" @('--cli', '--strategy', $s, '--mode', $mode, '--sim-block', 'discord.com', '--probe', 'discord.com', '--probe', 'example.com') `
                @{ 'discord.com' = @('Ok'); 'example.com' = @('Ok') } 'discord.com=Ok example.com=Ok'
        }
        $n++
    }

    # 5. Targeted untouched
    Test-Step '5. targeted leaves example.com untouched' @('--cli', '--strategy', 'split-sni', '--mode', 'targeted', '--probe', 'example.com') `
        @{ 'example.com' = @('Ok') } 'example.com=Ok, modified=0' {
            param($out)
            $m = [regex]::Match($out, 'engine modified=(\d+)')
            if ($m.Success) { @{ Ok = ($m.Groups[1].Value -eq '0'); Text = "modified=$($m.Groups[1].Value)" } }
            else { @{ Ok = $false; Text = 'modified=missing' } }
        }

    # 6a. DNS via probe
    Test-Step '6a. DoH (cloudflare) + probes' @('--cli', '--strategy', 'split-sni', '--mode', 'targeted', '--dns', 'cloudflare', '--probe', 'discord.com', '--probe', 'example.com') `
        @{ 'discord.com' = @('Ok'); 'example.com' = @('Ok') } 'discord.com=Ok example.com=Ok'

    }
    # 6c. Conclusive DoH interception check: flush the Windows DNS cache, then resolve three fresh
    # names through the system resolver while the engine runs; the interceptor must have answered them.
    Add-Line ''
    & ipconfig.exe /flushdns | Out-Null
    $resolveNames = @('www.wikipedia.org', 'www.mozilla.org', 'www.rust-lang.org')
    $a6c = @('--cli', '--strategy', 'split-sni', '--mode', 'targeted', '--dns', 'cloudflare')
    foreach ($rn in $resolveNames) { $a6c += @('--resolve', $rn) }
    $a6c += @('--probe', 'discord.com')
    Test-Step '6c. DoH interception (flushdns, 3 fresh names)' $a6c @{} 'all resolves ok, dns answered>=3' {
        param($out)
        $fails = @([regex]::Matches($out, 'resolve name=\S+ result=fail')).Count
        $oks = @([regex]::Matches($out, 'resolve name=\S+ result=(?!fail)\S+')).Count
        $m = [regex]::Matches($out, 'dns seen=(\d+) answered=(\d+) passed=(\d+) errors=(\d+)')
        $m = if ($m.Count -gt 0) { $m[$m.Count - 1] } else { [regex]::Match('', 'x') }
        $ans = if ($m.Success) { [int]$m.Groups[2].Value } else { -1 }
        @{ Ok = ($fails -eq 0 -and $oks -ge 3 -and $ans -ge 3); Text = "resolved=$oks failed=$fails dns_answered=$ans" }
    }

    if (-not $OnlyDns) {
    & ipconfig.exe /flushdns | Out-Null
    # 6b. Resolve-DnsName while a background engine with DoH runs (killed afterwards; no Ctrl+C available)
    Add-Line ''
    Add-Line '=== 6b. Resolve-DnsName while engine --dns cloudflare runs in background ==='
    $bgArgs = '--cli --strategy split-sni --mode targeted --dns cloudflare'
    Add-Line "> karasu-dpi-cli.exe $bgArgs  (then killed; Ctrl+C is not sent, so engine cleanup is the driver's job)"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe; $psi.Arguments = $bgArgs; $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $bg = [System.Diagnostics.Process]::Start($psi)
    $bgOut = $bg.StandardOutput.ReadToEndAsync(); $bgErr = $bg.StandardError.ReadToEndAsync()
    $dnsOk = $false; $dnsText = ''
    try {
        Start-Sleep -Seconds 1
        if ($bg.HasExited) {
            $dnsText = "engine exited early (code $($bg.ExitCode))"
        } else {
            try {
                $ans = @(Resolve-DnsName example.com -Type A -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'A' })
                $dnsOk = $ans.Count -gt 0
                $dnsText = if ($dnsOk) { 'answer: ' + (($ans | ForEach-Object { $_.IPAddress }) -join ',') } else { 'no A record in answer' }
            } catch { $dnsText = "Resolve-DnsName failed: $($_.Exception.Message)" }
        }
    } finally {
        if (-not $bg.HasExited) { try { $bg.Kill() } catch {} }
        $bg.WaitForExit(5000) | Out-Null
    }
    Add-Line "    $dnsText"
    try { if ($bgOut.Wait(2000)) { foreach ($l in ($bgOut.Result -split "`r?`n")) { if ($l.Trim()) { Add-Line "    [engine] $l" } } } } catch {}
    try { if ($bgErr.Wait(2000)) { foreach ($l in ($bgErr.Result -split "`r?`n")) { if ($l.Trim()) { Add-Line "    [engine err] $l" } } } } catch {}
    Add-Summary '6b. DNS resolves through DoH engine' 'A record answer' $dnsText $dnsOk
    Start-Sleep -Seconds 1

    # 7. Stop test
    Test-Step '7. after stop: nothing left blocking' @('--cli', '--probe', 'example.com') `
        @{ 'example.com' = @('Ok') } 'example.com=Ok'
    }

    # 8. Log tail
    Add-Line ''
    $logDir = Join-Path $env:ProgramData 'KarasuDPI\logs'
    $log = Get-ChildItem $logDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($log) {
        Add-Line "=== last 30 lines of $($log.FullName) ==="
        foreach ($l in (Get-Content $log.FullName -Tail 30)) { Add-Line "    $l" }
    } else { Add-Line "=== no log files in $logDir ===" }
} catch {
    Add-Line ''
    Add-Line "!! SCRIPT ERROR: $($_.Exception.Message)"
    Add-Summary 'script' 'no error' $_.Exception.Message $false
}

# Summary
$allPass = ($summary.Count -gt 0) -and (@($summary | Where-Object { $_.Verdict -ne 'PASS' }).Count -eq 0)
Add-Line ''
Add-Line '=== SUMMARY ==='
$table = ($summary | Format-Table -AutoSize -Wrap | Out-String -Width 200)
foreach ($l in ($table -split "`r?`n")) { if ($l.Trim()) { Add-Line $l } }
Add-Line $(if ($allPass) { 'OVERALL: PASS' } else { 'OVERALL: FAIL' })
[System.IO.File]::WriteAllLines($report, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Report written to $report"
if (-not $NoPause) { Read-Host 'Press Enter to close' }
exit $(if ($allPass) { 0 } else { 1 })
