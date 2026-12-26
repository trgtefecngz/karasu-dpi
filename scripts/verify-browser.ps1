# Proves on this PC that a REAL browser (Chrome, else Edge) gets discord.com open through the engine, against the
# local DPI simulator, and writes verify-browser-report.txt.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\verify-browser.ps1 [-RunMs 28000] [-BrowserTimeoutSec 25] [-NoPause] [-NoBuild] [-OnlyAuto]
# -OnlyAuto runs only the regression that matters for Auto (steps 1, 2 and 9: network check, failing baseline, Auto vs the simulator),
# in about 3 minutes. -NoBuild skips the cargo build (the sim exe must exist). scripts\verify-all.ps1 runs this script with
# -Elevated -NoPause -OnlyAuto after one build.
# Builds the sim exe (target\sim), re-launches itself elevated (UAC prompt), runs the scenarios, prints the report.
# Needs internet access (discord.com) and a Chrome or Edge install. Total runtime is about 7 minutes (12 engine runs of
# about 29 s each, two browser-only runs of about 15 s; a headless browser needs 10-15 s to start and stop).
# Never touches your browser profile or a running browser: every launch has its own temporary --user-data-dir (deleted
# afterwards) and only processes whose command line holds that directory are ever stopped.
#
# WHAT WAS WRONG IN THE FIRST RUN (2026-12-19) AND HOW THIS SCRIPT AVOIDS IT
#   * The browser loaded the main document over QUIC/HTTP3 (the simulator only looks at TCP), so the baseline "simulator,
#     no engine" opened the page and every result after it proved nothing. Now every TCP scenario forces TCP with
#     --disable-quic. QUIC is tested separately (scenarios 6a, 6b, 8).
#   * Of the TCP ClientHellos to Cloudflare addresses most were for cdn.discordapp.com, which `--sim-block discord.com`
#     does not match. Measured (7 runs): the discord.com hello of a Chromium browser is 1.7-1.8 KB and its SNI lies after
#     byte 1460 (segment 2) in about half of the runs, so a DPI that only reads the first segment misses it. The plain
#     first-segment simulator is therefore a coin flip; the new simulator mode `any-segment` (per packet, first 8
#     segments, complete host name as bytes) blocks the hello wherever the name is, so the baseline fails (the one exception
#     is a hello whose name the MSS cut itself splits, about 1%; the baseline gets a second attempt).
#   * A baseline that does not fail makes every dependent scenario INVALID, never PASS.
#
# "OPENS" means the MAIN DOCUMENT of https://discord.com/ loaded: `--dump-dom` printed a non-empty DOM and not a net error
# page. The simulator blocks only discord.com (not the CDN hosts such as cdn.discordapp.com): the page's sub-resources are
# not judged, only the connection that carries the main document, which is the one the simulator can break.
# ECH: the browser is started with --disable-features=DnsOverHttps,EncryptedClientHello (Edge still sends the GREASE extension;
# it is harmless). DNS shows that cdn.discordapp.com PUBLISHES an ECH key while discord.com does not, so only a discord.com ECH
# config could hide the name the simulator looks for. The report therefore counts non-empty ech_config_list values per host:
# those on a discord.com line make a result "not trustworthy" (expected 0); those of other hosts (cdn.discordapp.com ...) are
# only printed. The rows are judged by the discord.com document, whose name is in clear text, so they stand.
#
# Scenarios (each browser run is `--headless=new --dump-dom https://discord.com/` in a fresh profile):
#   1. no sim, no engine, TCP only: discord.com opens (this network and browser work at all). If not: all INVALID.
#   2. BASELINE: sim any-segment, no engine, TCP only: the page must NOT open and the sim must block >= 1 hello (up to 2
#      attempts). If it does not fail the baseline is invalid and every scenario that depends on it is INVALID.
#   3. sim any-segment + engine, Targeted + secure DNS (as the app runs it), strategies split-sni, disorder, fake-ttl-split:
#      opens, h2 session for discord.com over TCP, engine modified >= 1 hello, clean stop.
#   4. the same three strategies in General mode.
#      (Found by the offline tests of this script's simulator and fixed in the engine: Targeted + secure DNS, a KNOWN target
#      IP, and a hello whose SNI is in segment 2 used to leave the whole name in segment 2. If rows 3 fail intermittently
#      while rows 4 pass, suspect that path again.)
#   5. sim first-segment (the weaker DPI, it reads only the first segment): its own baseline (it fails only when the SNI
#      is in segment 1, about half of the runs; up to 2 attempts), then split-sni in Targeted and in General. If this
#      baseline never fails the three rows are INVALID (informational: they do not change the overall result).
#   6. QUIC allowed, Targeted + secure DNS: (a) the browser is forced to QUIC with --origin-to-force-quic-on=discord.com:443
#      and the engine counts quic_dropped >= 1. The page FAILING to load there is EXPECTED: that flag forbids the TCP
#      fallback, and the engine drops the QUIC Initial packets. (b) without the flag and without --disable-quic the page
#      opens over TCP (h2 session seen), quic_dropped >= 1, engine modified >= 1 (depends on the baseline of 2).
#   7. IPv6, only when this PC has working IPv6 (curl -6): sim + engine, the browser is pinned to the AAAA address.
#      Without IPv6 the scenario is SKIPPED, which is not a PASS.
#   8. engine off again and no sim, QUIC allowed (the reverse check): no karasu process is left, discord.com opens, and QUIC
#      is really used (QUIC session events in the net log >= 1000; a browser that works only through the engine's QUIC drop
#      would show nothing here).
#   9. (the only scenario of -OnlyAuto, after steps 1 and 2) AUTO: sim any-segment, the engine started as `--cli --auto --mode targeted
#      --dns cloudflare` (NOT a forced strategy; the cache is removed first and restored at the end), wait for state Active, then
#      the browser must open discord.com over TCP (h2 session seen). The strategy Auto chose is printed. Needs the failing
#      baseline of step 2, otherwise INVALID. Auto probes with a normal and a browser-sized hello and must pick
#      something a real browser survives.
# Evidence in the report: the ClientHello size the browser really sent (from its --log-net-log), whether QUIC was
# attempted, and the engine's own counters. A ClientHello larger than about one segment (1400 bytes) proves that the
# multi-segment path was exercised; if the hello fits one segment the report says "NOT PROVEN" for that claim.
# If the engine fails a VALID scenario that is a real engine bug: the script does not bend the test, it reports FAIL.
#
# HOW THE BROWSER IS STARTED (important): this script is elevated (WinDivert needs it), but a browser should not run
# elevated: Chrome and Edge may refuse to start as administrator, or run with another sandbox than your real browser,
# which would make the test unrealistic. So each browser launch is a one-shot Scheduled Task that runs with the
# interactive user's normal (limited) token (RunLevel Limited, LogonType Interactive; no password is needed). The
# task runs a small .cmd file that starts the browser with stdout redirected to a file (that is how --dump-dom is
# captured) and writes a "done" marker. A self-test at the start checks that this works; if the task cannot run (for
# example the elevating account is not the logged-on user) the script falls back to starting the browser directly from
# this elevated process, with --no-sandbox, and says so in the report.
#
# Nothing here changes your config or cache: the engine runs with --strategy flags only. cache.toml is still backed up
# and restored like in verify-selfheal.ps1, in case a future scenario uses --auto.
param([switch]$Elevated, [switch]$NoPause, [switch]$NoBuild, [switch]$OnlyAuto, [int]$RunMs = 28000, [int]$BrowserTimeoutSec = 25)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\sim\release\karasu-dpi-cli.exe'
$report = Join-Path $root 'verify-browser-report.txt'
$dataDir = Join-Path $env:ProgramData 'KarasuDPI'
$cachePath = Join-Path $dataDir 'cache.toml'
$StepSlackMs = 15000      # the exe may run --run-ms plus this much before it is killed
$Url = 'https://discord.com/'
$MinMultiSegmentBytes = 1400   # a hello larger than this needs more than one TCP segment (typical MSS 1460)

function Find-Browser {
    $pf = $env:ProgramFiles; $pf86 = ${env:ProgramFiles(x86)}
    $chrome = @("$pf\Google\Chrome\Application\chrome.exe", "$pf86\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
    $edge = @("$pf86\Microsoft\Edge\Application\msedge.exe", "$pf\Microsoft\Edge\Application\msedge.exe")
    foreach ($p in $chrome) { if ($p -and (Test-Path $p)) { return @{ Name = 'Chrome'; Path = $p } } }
    foreach ($p in $edge) { if ($p -and (Test-Path $p)) { return @{ Name = 'Edge'; Path = $p } } }
    return $null
}

if ($RunMs -lt ($BrowserTimeoutSec * 1000 + 3000)) { Write-Host "-RunMs must be at least BrowserTimeoutSec*1000+3000 ($($BrowserTimeoutSec * 1000 + 3000))"; exit 2 }

if (-not $Elevated) {
    if (-not (Find-Browser)) { Write-Host 'Neither Chrome nor Edge is installed; nothing to test.'; exit 2 }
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
        $elevArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"", '-Elevated', '-RunMs', "$RunMs", '-BrowserTimeoutSec', "$BrowserTimeoutSec")
        if ($NoPause) { $elevArgs += '-NoPause' }
        if ($OnlyAuto) { $elevArgs += '-OnlyAuto' }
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
# $core = $false marks rows whose INVALID verdict is informational (it does not change the overall result).
function Add-Summary([string]$step, [string]$expected, [string]$actual, [string]$verdict, [bool]$core = $true) {
    $summary.Add([pscustomobject]@{ Step = $step; Expected = $expected; Actual = $actual; Verdict = $verdict; Core = $core })
}

$work = Join-Path $env:TEMP ('karasu-browser-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$browser = Find-Browser
$launchTier = 'task'      # 'task' (limited token) or 'elevated' (fallback, --no-sandbox)
$taskNames = New-Object System.Collections.Generic.List[string]
$holdListener = $null
$helloEvidence = New-Object System.Collections.Generic.List[object]   # one entry per engine scenario: @{ Id; Hello; Modified }

# ---- cache backup (same idea as verify-selfheal.ps1) ----
$cacheBackup = Join-Path $dataDir 'cache.toml.browser-backup'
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

function Remove-Cache { if (Test-Path $cachePath) { Remove-Item $cachePath -Force } }

# ---- starting the karasu exe: through a .cmd so stdout/stderr land in a file we can poll ----
function Quote-Arg([string]$a) { if ($a -match '\s') { '"' + $a + '"' } else { $a } }
function Start-Karasu([string[]]$ArgList, [string]$tag) {
    $out = Join-Path $work "exe-$tag.txt"
    $bat = Join-Path $work "exe-$tag.cmd"
    $q = ($ArgList | ForEach-Object { Quote-Arg $_ }) -join ' '
    # The exe path goes through the environment: a non-ASCII letter in the folder name would be lost in the ASCII .cmd.
    $env:KARASU_VERIFY_EXE = $exe
    Set-Content -Path $bat -Encoding ASCII -Value "@echo off`r`n`"%KARASU_VERIFY_EXE%`" $q > `"$out`" 2>&1"
    $p = Start-Process -FilePath $env:ComSpec -ArgumentList @('/d', '/c', "`"$bat`"") -WindowStyle Hidden -PassThru
    return @{ Proc = $p; Out = $out; Sw = [System.Diagnostics.Stopwatch]::StartNew() }
}
function Read-KarasuOut($h) {
    if (-not (Test-Path $h.Out)) { return '' }
    try {
        $fs = [System.IO.File]::Open($h.Out, 'Open', 'Read', 'ReadWrite')
        try { $sr = New-Object System.IO.StreamReader($fs); return $sr.ReadToEnd() } finally { $fs.Dispose() }
    } catch { return '' }
}
# Waits for the "engine:" line (printed once the simulator and the engine are attached), then a short settle.
function Wait-KarasuReady($h, [int]$TimeoutMs = 20000) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        if ((Read-KarasuOut $h) -match '(?m)^engine: ') { Start-Sleep -Milliseconds 700; return $true }
        if ($h.Proc.HasExited) { return ((Read-KarasuOut $h) -match '(?m)^engine: ') }
        Start-Sleep -Milliseconds 150
    }
    return $false
}
function Stop-Karasu($h, [int]$LimitMs = 0) {
    $limit = if ($LimitMs -gt 0) { $LimitMs } else { $RunMs + $StepSlackMs }
    $timedOut = $false
    $left = [int][math]::Max(1000, $limit - $h.Sw.ElapsedMilliseconds)
    if (-not $h.Proc.WaitForExit($left)) {
        $timedOut = $true
        & taskkill.exe /T /F /PID $h.Proc.Id 2>&1 | Out-Null
        $h.Proc.WaitForExit(5000) | Out-Null
    }
    $text = Read-KarasuOut $h
    $code = if ($timedOut) { -1 } else { $h.Proc.ExitCode }
    $m = [regex]::Match($text, 'final stats: StatsSnapshot \{([^}]*)\}')
    $st = @{}
    if ($m.Success) { foreach ($kv in [regex]::Matches($m.Groups[1].Value, '(\w+): (\d+)')) { $st[$kv.Groups[1].Value] = [int64]$kv.Groups[2].Value } }
    $simBlocked = -1
    foreach ($sm in [regex]::Matches($text, 'sim blocked=(\d+) allowed=(\d+)')) { $simBlocked = [int64]$sm.Groups[1].Value }
    return @{ Code = $code; TimedOut = $timedOut; Text = $text; Stats = $st; SimBlocked = $simBlocked; CleanStop = ((-not $timedOut) -and ($text -match 'stopping')) }
}

# ---- launching the browser with a normal (limited) token ----
function Invoke-Launch([string]$bat, [string]$done, [int]$TimeoutSec, [string]$marker) {
    # Runs $bat (which must create $done at its end) and waits up to $TimeoutSec s. Returns $true when $done appeared.
    if ($script:launchTier -eq 'task') {
        $name = 'KarasuVerifyBrowser-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $action = New-ScheduledTaskAction -Execute $env:ComSpec -Argument "/d /c `"$bat`""
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 3)
        Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        $script:taskNames.Add($name)
        Start-ScheduledTask -TaskName $name
    } else {
        Start-Process -FilePath $env:ComSpec -ArgumentList @('/d', '/c', "`"$bat`"") -WindowStyle Hidden | Out-Null
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        if (Test-Path $done) { return $true }
        Start-Sleep -Milliseconds 200
    }
    return $false
}
# Stops only processes started with our temporary profile directory (never anyone else's browser).
function Stop-ProfileProcesses([string]$profileDir) {
    try {
        $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($profileDir) })
        foreach ($pr in $procs) { try { Stop-Process -Id $pr.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }
    } catch {}
}
function Remove-Task([string]$name) {
    try { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue } catch {}
    try { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue } catch {}
}
function Remove-DirQuiet([string]$dir) {
    for ($i = 0; $i -lt 5; $i++) {
        if (-not (Test-Path $dir)) { return }
        try { Remove-Item $dir -Recurse -Force -ErrorAction Stop; return } catch { Start-Sleep -Milliseconds 500 }
    }
    Add-Line "    (could not delete the temporary profile $dir)"
}

# ---- net log: what the browser really sent ----
function Get-ConstId([string]$block, [string]$name) {
    $m = [regex]::Match($block, '"' + [regex]::Escape($name) + '":(\d+)')
    if ($m.Success) { return [int]$m.Groups[1].Value } else { return -1 }
}
# Reads the browser's net log. The ClientHello sizes are only those of sockets whose connect address is one of the
# addresses the browser itself resolved for a discord name (the "domain_name" results in the log) or one of -ExtraIps;
# other hosts' sockets (the browser's own background traffic) are ignored. The size is what the browser WROTE to the
# socket (one write per hello), not the number of segments on the wire.
function Get-NetLogInfo([string]$path, [string[]]$ExtraIps = @()) {
    $info = @{ Ok = $false; Hello = @(); HelloMin = 0; HelloMax = 0; OtherHellos = 0; V6Connect = $false; H2Discord = $false; QuicEvents = 0; EchConfigs = 0; EchOther = 0; Error = '' }
    if (-not (Test-Path $path)) { $info.Error = 'no net log file'; return $info }
    try {
        $ord = [System.StringComparison]::Ordinal
        $evSent = -1; $evConn = -1; $evH2 = -1; $quicSrc = @()
        $conn = @{}; $sent = @{}
        $discordIps = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($e in $ExtraIps) { [void]$discordIps.Add($e) }
        $n = 0
        foreach ($line in [System.IO.File]::ReadLines($path)) {
            $n++
            if ($n -eq 1) {
                $ev = [regex]::Match($line, '"logEventTypes":\{([^}]*)\}').Groups[1].Value
                $sr = [regex]::Match($line, '"logSourceType":\{([^}]*)\}').Groups[1].Value
                $evSent = Get-ConstId $ev 'SOCKET_BYTES_SENT'
                $evConn = Get-ConstId $ev 'TCP_CONNECT'
                $evH2 = Get-ConstId $ev 'HTTP2_SESSION'
                foreach ($nm in @('QUIC_SESSION', 'HTTP3_SESSION')) { $id = Get-ConstId $sr $nm; if ($id -ge 0) { $quicSrc += ('","type":' + $id + '},"time"') } }
                if ($evSent -lt 0 -or $evConn -lt 0) { $info.Error = 'cannot read the net log constants'; return $info }
                $tSent = '"type":' + $evSent + '}'; $tConn = '"type":' + $evConn + '}'; $tH2 = '"type":' + $evH2 + '}'
                continue
            }
            if ($line.EndsWith($tSent, $ord) -or $line.EndsWith($tSent + ',', $ord)) {
                $m = [regex]::Match($line, '"byte_count":(\d+)\},"phase":\d+,"source":\{"id":(\d+),')
                if ($m.Success -and -not $sent.ContainsKey($m.Groups[2].Value)) { $sent[$m.Groups[2].Value] = [int]$m.Groups[1].Value }
            } elseif ($line.EndsWith($tConn, $ord) -or $line.EndsWith($tConn + ',', $ord)) {
                $m = [regex]::Match($line, '"address_list":\["([^"]+)"[^\]]*\].*?"source":\{"id":(\d+),')
                if ($m.Success) { $conn[$m.Groups[2].Value] = $m.Groups[1].Value }
            } else {
                if ($line.Contains('"domain_name":"') -and $line.Contains('"endpoints"')) {
                    foreach ($dm in [regex]::Matches($line, '"domain_name":"([^"]*discord[^"]*)","endpoints":\[(.*?)\]')) {
                        foreach ($am in [regex]::Matches($dm.Groups[2].Value, '"address":"([^"]+)"')) { [void]$discordIps.Add($am.Groups[1].Value) }
                    }
                }
                if ($line.Contains('"ech_config_list":"') -and -not $line.Contains('"ech_config_list":""')) {
                    # Only discord.com matters (the simulator looks for that name). "discord.com" is not a substring of
                    # "discordapp.com", so cdn.discordapp.com lines (which publish an ECH key) land in EchOther.
                    if ($line.Contains('discord.com') -and -not $line.Contains('discordapp')) { $info.EchConfigs++ } else { $info.EchOther++ }
                }
                foreach ($q in $quicSrc) { if ($line.Contains($q)) { $info.QuicEvents++; break } }
                if ($evH2 -ge 0 -and $line.Contains('"host":"discord.com:443"') -and ($line.EndsWith($tH2, $ord) -or $line.EndsWith($tH2 + ',', $ord))) { $info.H2Discord = $true }
            }
        }
        $sizes = @()
        foreach ($k in $sent.Keys) {
            $addr = $conn[$k]
            if (-not $addr -or -not $addr.EndsWith(':443', $ord) -or $sent[$k] -lt 200) { continue }
            $ip = $addr.Substring(0, $addr.Length - 4).Trim('[', ']')
            if ($discordIps.Contains($ip)) {
                $sizes += $sent[$k]
                if ($ip.Contains(':')) { $info.V6Connect = $true }
            } else { $info.OtherHellos++ }
        }
        $info.Hello = @($sizes | Sort-Object)
        if ($sizes.Count -gt 0) {
            $mm = $sizes | Measure-Object -Minimum -Maximum
            $info.HelloMin = $mm.Minimum; $info.HelloMax = $mm.Maximum
        }
        $info.Ok = $true
    } catch { $info.Error = $_.Exception.Message }
    return $info
}

# ---- one browser run ----
function Invoke-Browser([string]$tag, [string[]]$Extra, [string[]]$ExtraIps = @()) {
    $prof = Join-Path $work "profile-$tag"
    $dom = Join-Path $work "dom-$tag.html"
    $err = Join-Path $work "err-$tag.txt"
    $done = Join-Path $work "done-$tag.txt"
    $net = Join-Path $work "net-$tag.json"
    $bat = Join-Path $work "browser-$tag.cmd"
    $args2 = @('--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--disable-extensions',
        '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-features=DnsOverHttps,EncryptedClientHello',
        "--user-data-dir=$prof", "--log-net-log=$net", '--virtual-time-budget=3000')
    if ($script:launchTier -ne 'task') { $args2 += '--no-sandbox' }
    $args2 += $Extra
    $args2 += '--dump-dom'
    $args2 += $Url
    $q = ($args2 | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $content = "@echo off`r`n`"$($browser.Path)`" $q > `"$dom`" 2> `"$err`"`r`necho %ERRORLEVEL%> `"$done`"`r`n"
    Set-Content -Path $bat -Encoding ASCII -Value $content
    Remove-Item $done -Force -ErrorAction SilentlyContinue
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $finished = Invoke-Launch $bat $done $BrowserTimeoutSec ''
    $secs = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    if (-not $finished) { Stop-ProfileProcesses $prof; Start-Sleep -Milliseconds 800 }
    $domText = ''
    if (Test-Path $dom) { try { $domText = [System.IO.File]::ReadAllText($dom) } catch {} }
    $errText = ''
    if (Test-Path $err) { try { $errText = ([System.IO.File]::ReadAllText($err) -split "`r?`n" | Where-Object { $_ -match 'ERR_[A-Z_]+|net::' } | Select-Object -First 1) } catch {} }
    $opened = ($domText.Length -gt 1000) -and ($domText -match '<html') -and ($domText -notmatch 'class="neterror"|id="main-frame-error"')
    Stop-ProfileProcesses $prof
    $netInfo = Get-NetLogInfo $net $ExtraIps
    Remove-DirQuiet $prof
    Remove-Item $net, $dom -Force -ErrorAction SilentlyContinue
    return @{ Opened = $opened; DomLen = $domText.Length; TimedOut = (-not $finished); Secs = $secs; Net = $netInfo; Err = $errText }
}

function Show-Browser($b) {
    Add-Line ("    browser ({0}, {1}): opened={2} dom={3} bytes{4}, took {5} s" -f $browser.Name, $launchTier, $b.Opened, $b.DomLen, $(if ($b.TimedOut) { ', TIMED OUT (killed)' } else { '' }), $b.Secs)
    $n = $b.Net
    if ($n.Ok) {
        $sizes = if ($n.Hello.Count -gt 0) { ($n.Hello -join ',') } else { 'none seen' }
        Add-Line ("    net log: ClientHello written to discord-named sockets (:443, discord.com AND cdn.discordapp.com ...) = {0} bytes (smallest {1}, largest {2}; {3} other hello(s) ignored); discord.com h2 session seen: {4}; QUIC/HTTP3 session events: {5}; IPv6 connect to discord: {6}; non-empty ECH configs in the log: {7} for discord.com, {8} for other hosts (cdn.discordapp.com publishes one; harmless)" -f $sizes, $n.HelloMin, $n.HelloMax, $n.OtherHellos, $n.H2Discord, $n.QuicEvents, $n.V6Connect, $n.EchConfigs, $n.EchOther)
    } else { Add-Line "    net log: unusable ($($n.Error))" }
    if (-not $b.Opened -and $b.Err) { Add-Line "    browser stderr: $($b.Err)" }
}
function Show-Engine($x) {
    $s = $x.Stats
    if ($s.Count -gt 0) { Add-Line ("    engine: modified={0} passed={1} errors={2} rst_after_hello={3} quic_dropped={4}; exit code {5}, {6}" -f $s['modified'], $s['passed'], $s['errors'], $s['rst_after_hello'], $s['quic_dropped'], $x.Code, $(if ($x.CleanStop) { 'clean stop' } else { 'NO clean stop' })) }
    else { Add-Line "    engine: no final stats line; exit code $($x.Code)$(if ($x.TimedOut) { ' (TIMED OUT, killed)' })" }
    if ($x.SimBlocked -ge 0) { Add-Line "    sim blocked=$($x.SimBlocked)" }
}
function Get-Stat($x, [string]$k) { if ($x.Stats.ContainsKey($k)) { return [int64]$x.Stats[$k] } else { return 0 } }

# One scenario with the engine/simulator process running while the browser runs.
function Invoke-Engine-Case([string]$id, [string[]]$ExeArgs, [string[]]$BrowserExtra, [string[]]$ExtraIps = @()) {
    Add-Line ("> karasu-dpi-cli.exe " + ($ExeArgs -join ' '))
    $h = Start-Karasu $ExeArgs $id
    $ready = Wait-KarasuReady $h
    $b = $null
    if ($ready) { $b = Invoke-Browser $id $BrowserExtra $ExtraIps } else { Add-Line '!! the engine did not report ready' }
    $x = Stop-Karasu $h
    if (-not $ready) { Add-Line ("    output: " + (($x.Text -split "`r?`n" | Select-Object -First 5) -join ' | ')) }
    if ($b) { Show-Browser $b }
    Show-Engine $x
    return @{ B = $b; X = $x; Ready = $ready }
}

$TcpOnly = @('--disable-quic')   # browser flag: no QUIC/HTTP3, so the main document MUST travel over TCP, where the simulator looks
$MinQuicEvents = 1000            # QUIC session events in the net log that mean "QUIC was really used" (a QUIC page load makes ~100000)
$SimHost = 'discord.com'

# Engine/sim arguments. Targeted runs use secure DNS (cloudflare) as the real app does, so the engine also learns the
# target IPs; General runs leave DNS alone.
function Get-EngineArgs([string]$strategy, [string]$mode, [string]$simMode) {
    $a = @('--cli', '--strategy', $strategy, '--mode', $mode)
    if ($mode -eq 'targeted') { $a += @('--dns', 'cloudflare') }
    $a += @('--sim-block', $SimHost, '--sim-mode', $simMode, '--run-ms', "$RunMs")
    return $a
}

# A baseline: the simulator alone (no engine), browser TCP only. VALID only when the page does NOT open and the simulator
# really blocked at least one hello. Up to two attempts (the SNI position of a browser hello varies from run to run).
function Test-Baseline([string]$step, [string]$simMode, [bool]$core) {
    $valid = $false
    $txt = ''
    if (-not $holdListener) {
        Add-Line ''
        Add-Line "=== $step ==="
        Add-Line '    127.0.0.1:443 is in use: the simulator-only run cannot be started. SKIPPED, so the baseline is INVALID.'
        Add-Summary $step 'page fails, sim blocked >= 1 hello' 'SKIPPED: 127.0.0.1:443 in use' 'INVALID' $core
        return $false
    }
    for ($try = 1; $try -le 2 -and -not $valid; $try++) {
        Add-Line ''
        Add-Line "=== $step (attempt $try of 2) ==="
        $r = Invoke-Engine-Case "base-$simMode-$try" @('--cli', '--sim-block', $SimHost, '--sim-mode', $simMode, '--probe', '127.0.0.1', '--timeout-ms', "$RunMs") $TcpOnly
        if (-not $r.B) { $txt = 'engine/sim did not start'; continue }
        $blocked = [int64]$r.X.SimBlocked
        $txt = "opened=$($r.B.Opened), sim blocked=$blocked, h2 session for discord.com=$($r.B.Net.H2Discord)"
        if ((-not $r.B.Opened) -and ($blocked -ge 1)) { $valid = $true }
        else { Add-Line "    the baseline did not fail ($txt)$(if ($try -lt 2) { '; trying once more' })" }
    }
    if ($valid) { Add-Summary $step 'page fails, sim blocked >= 1 hello' $txt 'PASS' $core }
    else { Add-Summary $step 'page fails, sim blocked >= 1 hello' "$txt; the baseline did not fail: dependent rows are INVALID" 'INVALID' $core }
    return $valid
}

# One engine scenario against the simulator, browser TCP only. PASS needs: the main document opened, over TCP/h2, the engine
# rewrote at least one hello and stopped cleanly. Without a failing baseline the row is INVALID and nothing is run.
function Test-Bypass([string]$step, [string]$strategy, [string]$mode, [string]$simMode, [bool]$baseValid, [bool]$core) {
    $expected = 'opens (TCP, h2), engine modified >= 1 hello, clean stop'
    if (-not $baseValid) {
        Add-Line ''
        Add-Line "=== ${step}: NOT RUN (the baseline did not fail, so a pass would prove nothing) ==="
        Add-Summary $step $expected 'not run: baseline did not fail' 'INVALID' $core
        return
    }
    Add-Line ''
    Add-Line "=== $step ==="
    if ($mode -eq 'targeted') { & ipconfig.exe /flushdns 2>&1 | Out-Null }
    $r = Invoke-Engine-Case ("bp-" + ($step -replace '[^A-Za-z0-9]', '')) (Get-EngineArgs $strategy $mode $simMode) $TcpOnly
    if (-not $r.B) { Add-Summary $step $expected 'engine/sim did not start' 'FAIL' $core; return }
    $mod = Get-Stat $r.X 'modified'
    $h2 = $r.B.Net.H2Discord
    $pass = $r.B.Opened -and $h2 -and ($mod -ge 1) -and $r.X.CleanStop
    $actual = "opened=$($r.B.Opened), h2=$h2, modified=$mod, sim blocked=$($r.X.SimBlocked), $(if ($r.X.CleanStop) { 'clean stop' } else { 'NO clean stop' })"
    if ($r.B.Net.EchConfigs -gt 0) { $actual += "; ECH configs seen in the log: $($r.B.Net.EchConfigs) (discord.com ECH config: result not trustworthy)" }
    Add-Summary $step $expected $actual $(if ($pass) { 'PASS' } else { 'FAIL' }) $core
    $helloEvidence.Add(@{ Id = $step; Hello = $r.B.Net.HelloMin; Modified = $mod; Opened = $r.B.Opened })
}

# AUTO: the engine started as `--cli --auto` (no forced strategy) against the any-segment simulator. Waits for state Active,
# then the browser must open the page over TCP. Needs the failing baseline, otherwise INVALID. The cache is removed first so Auto
# really selects (Restore-Cache puts the user's cache back at the end).
$AutoRunMs = 75000        # engine lifetime: selection (<= 40 s) + one browser run (<= BrowserTimeoutSec) + margin
$AutoActiveWaitMs = 40000 # Auto must be Active within this long (ISP lookup <= 10 s, baseline <= 6.3 s, then the first candidate)
function Wait-AutoActive($h, [int]$TimeoutMs) {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        $m = [regex]::Match((Read-KarasuOut $h), 'auto: state=active strategy=(\S+)')
        if ($m.Success) { return $m.Groups[1].Value }
        if ($h.Proc.HasExited) { return $null }
        Start-Sleep -Milliseconds 300
    }
    return $null
}
function Test-AutoBypass([bool]$baseValid) {
    $step = '9. Auto (--auto, no forced strategy) vs sim any-segment'
    $expected = 'Auto reaches Active with a strategy, discord.com opens over TCP (h2), clean stop, no karasu process left'
    if (-not $baseValid) {
        Add-Line ''
        Add-Line "=== ${step}: NOT RUN (the baseline did not fail, so a pass would prove nothing) ==="
        Add-Summary $step $expected 'not run: baseline did not fail' 'INVALID' $true
        return
    }
    Add-Line ''
    Add-Line "=== $step ==="
    Remove-Cache
    & ipconfig.exe /flushdns 2>&1 | Out-Null
    $autoArgs = @('--cli', '--auto', '--mode', 'targeted', '--dns', 'cloudflare', '--sim-block', $SimHost, '--sim-mode', 'any-segment', '--run-ms', "$AutoRunMs")
    Add-Line ("> karasu-dpi-cli.exe " + ($autoArgs -join ' '))
    $h = Start-Karasu $autoArgs 'auto'
    $chosen = Wait-AutoActive $h $AutoActiveWaitMs
    $b = $null
    $activeAfter = [math]::Round($h.Sw.Elapsed.TotalSeconds, 1)
    if ($chosen -and $chosen -ne 'none') {
        Add-Line "    Auto chose: $chosen (Active after $activeAfter s)"
        & ipconfig.exe /flushdns 2>&1 | Out-Null
        $b = Invoke-Browser 'auto' $TcpOnly
    } else {
        Add-Line "!! Auto was not Active with a strategy within $($AutoActiveWaitMs / 1000) s"
    }
    $x = Stop-Karasu $h ($AutoRunMs + $StepSlackMs)
    if ($b) { Show-Browser $b }
    foreach ($l in ($x.Text -split "`r?`n")) { if ($l -match '^(auto:|sim:|error)') { Add-Line "    $l" } }
    Add-Line "    exit code $($x.Code), $(if ($x.CleanStop) { 'clean stop' } else { 'NO clean stop' })"
    Start-Sleep -Seconds 1
    $left = @(Get-Process -Name 'karasu-dpi-cli' -ErrorAction SilentlyContinue)
    if ($b) {
        $h2 = $b.Net.H2Discord
        $pass = $b.Opened -and $h2 -and $x.CleanStop -and ($left.Count -eq 0)
        $actual = "Auto chose $chosen after $activeAfter s; opened=$($b.Opened), h2=$h2, browser ClientHello sizes=$(if ($b.Net.Hello.Count -gt 0) { $b.Net.Hello -join ',' } else { 'none seen' }), $(if ($x.CleanStop) { 'clean stop' } else { 'NO clean stop' }), processes left=$($left.Count)"
        if ($b.Net.EchConfigs -gt 0) { $actual += "; ECH config for discord.com seen in the log (result not trustworthy)" }
        Add-Summary $step $expected $actual $(if ($pass) { 'PASS' } else { 'FAIL' })
    } else {
        Add-Summary $step $expected "Auto not Active with a strategy within $($AutoActiveWaitMs / 1000) s (last: $(if ($chosen) { $chosen } else { 'none' }))" 'FAIL'
    }
}

try { Backup-Cache } catch { Add-Line "!! cannot back up the cache: $($_.Exception.Message); no scenario runs"; $summary.Add([pscustomobject]@{ Step = 'script'; Expected = 'cache backup'; Actual = 'failed'; Verdict = 'FAIL'; Core = $true }); $browser = $null }
try {
    Add-Line "Karasu DPI browser verification  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    Add-Line "exe: $exe"
    if (-not $browser) { throw 'cannot continue (no browser or no cache backup)' }
    if (-not (Test-Path $exe)) { throw "Missing $exe" }
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { throw 'curl.exe not found' }
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    Add-Line "browser: $($browser.Name) at $($browser.Path)"
    Add-Line "work dir (deleted at the end): $work"

    Add-Line ''
    Add-Line '=== 0. Pre-check ==='
    $sc = (& sc.exe query WinDivert 2>&1 | Out-String)
    $state = [regex]::Match($sc, 'STATE\s*:\s*\d+\s+(\w+)')
    if ($state.Success) { Add-Line "    WinDivert service state: $($state.Groups[1].Value)" } else { Add-Line '    WinDivert service: not installed / not loaded' }
    $others = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like '*dpi*' -and $_.ProcessName -ne 'karasu-dpi-cli' })
    foreach ($o in $others) { Add-Line "    WARNING: other process: $($o.ProcessName) (pid $($o.Id)); results may be affected" }
    # Launch self-test: the limited-token task must be able to run a .cmd and write a file.
    $selfBat = Join-Path $work 'selftest.cmd'; $selfDone = Join-Path $work 'selftest.done'
    Set-Content -Path $selfBat -Encoding ASCII -Value "@echo off`r`necho ok> `"$selfDone`"`r`n"
    $ok = $false
    try { $ok = Invoke-Launch $selfBat $selfDone 20 '' } catch { Add-Line "    scheduled task launch failed: $($_.Exception.Message)" }
    if ($ok) {
        Add-Line '    browser launch: scheduled task with the normal (limited) user token: OK'
    } else {
        $launchTier = 'elevated'
        Add-Line '    browser launch: the limited-token task did not run; FALLBACK: the browser runs elevated with --no-sandbox (less realistic)'
    }
    foreach ($t in @($taskNames)) { Remove-Task $t }
    $taskNames.Clear()
    # A listener on 127.0.0.1:443 that never answers: scenario 2 uses it to keep the simulator running without an engine
    # (the CLI exits right after its probes, and `--probe 127.0.0.1 --timeout-ms N` takes N ms to time out).
    try {
        $holdListener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 443)
        $holdListener.Start()
    } catch { $holdListener = $null; Add-Line "    note: 127.0.0.1:443 is in use ($($_.Exception.Message)); scenario 2 will be SKIPPED" }

    # 1. network and browser work at all (TCP only)
    Add-Line ''
    Add-Line '=== 1. no simulator, no engine, TCP only (--disable-quic) ==='
    $b1 = Invoke-Browser 's1' $TcpOnly
    Show-Browser $b1
    $netOk = $b1.Opened -and $b1.Net.H2Discord
    Add-Summary '1. no sim, no engine (TCP)' 'discord.com opens over TCP (h2 session seen)' "opened=$($b1.Opened), h2=$($b1.Net.H2Discord)" $(if ($netOk) { 'PASS' } else { 'FAIL' })
    if (-not $netOk) { Add-Line '    NOTE: discord.com does not open over TCP even without the simulator: this network may block it for real (or the browser cannot start). Nothing below can be valid.' }

    # 2. baseline for any-segment
    $baseAny = $false
    if ($netOk) { $baseAny = Test-Baseline '2. baseline: sim any-segment, no engine (TCP)' 'any-segment' $true }
    else { Add-Summary '2. baseline: sim any-segment, no engine (TCP)' 'page fails, sim blocked >= 1 hello' 'not run: step 1 failed' 'INVALID' $true }

    if ($OnlyAuto) {
        # 9. only the Auto scenario (see the header)
        Test-AutoBypass $baseAny
        # The new methods, each against a box it is made for.
        $baseField = Test-Baseline '10. baseline: sim field-no-decoys, no engine (TCP)' 'field-no-decoys' $true
        Test-Bypass '10a. field-no-ttl + overlap / targeted' 'overlap' 'targeted' 'field-no-ttl' $baseField $true
        Test-Bypass '10b. field-no-ttl + fake-seq / targeted' 'fake-seq' 'targeted' 'field-no-ttl' $baseField $true
        Test-Bypass '10c. field-no-decoys + overlap-reversed / targeted' 'overlap-reversed' 'targeted' 'field-no-decoys' $baseField $true
        Test-Bypass '10d. field-plain + fake-copy / targeted' 'fake-copy' 'targeted' 'field-plain' $baseField $true
    } else {
    # 3 and 4. strategies in both modes against any-segment
    foreach ($mode in @('targeted', 'general')) {
        $num = if ($mode -eq 'targeted') { '3' } else { '4' }
        foreach ($s in @('split-sni', 'disorder', 'fake-ttl-split')) {
            Test-Bypass "$num. any-segment + $s / $mode" $s $mode 'any-segment' $baseAny $true
        }
    }

    # 5. the weaker first-segment DPI (informational: its baseline only fails when the SNI is in segment 1)
    $baseFirst = $false
    if ($netOk) { $baseFirst = Test-Baseline '5a. baseline: sim first-segment, no engine (TCP)' 'first-segment' $false }
    else { Add-Summary '5a. baseline: sim first-segment, no engine (TCP)' 'page fails, sim blocked >= 1 hello' 'not run: step 1 failed' 'INVALID' $false }
    foreach ($mode in @('targeted', 'general')) {
        Test-Bypass "5. first-segment + split-sni / $mode" 'split-sni' $mode 'first-segment' $baseFirst $false
    }

    # 6. QUIC
    Add-Line ''
    Add-Line '=== 6a. QUIC allowed, browser FORCED to QUIC, Targeted + secure DNS (so the engine knows the target IPs) ==='
    Add-Line '    The page is expected NOT to load here: the flag forbids the TCP fallback and the engine drops the QUIC Initial packets.'
    Add-Line '    What is checked is only that the engine really dropped QUIC (quic_dropped >= 1) and stopped cleanly.'
    & ipconfig.exe /flushdns 2>&1 | Out-Null
    $quicArgs = Get-EngineArgs 'split-sni' 'targeted' 'any-segment'
    $r = Invoke-Engine-Case 's6a' $quicArgs @('--origin-to-force-quic-on=discord.com:443')
    if ($r.B) {
        $qd = Get-Stat $r.X 'quic_dropped'
        $pass = ($qd -ge 1) -and $r.X.CleanStop
        $txt = "quic_dropped=$qd, QUIC session events in the net log=$($r.B.Net.QuicEvents), page opened=$($r.B.Opened) (failing to load is expected here)"
        if ($qd -lt 1) { $txt += '; the engine never learned the target IP: the browser may have used its own DNS' }
        Add-Summary '6a. QUIC dropped (forced QUIC)' 'quic_dropped >= 1 (page load failure is expected)' $txt $(if ($pass) { 'PASS' } else { 'FAIL' })
    } else { Add-Summary '6a. QUIC dropped (forced QUIC)' 'quic_dropped >= 1' 'engine/sim did not start' 'FAIL' }
    Add-Line ''
    if ($baseAny) {
        Add-Line '=== 6b. QUIC allowed (no forced QUIC, no --disable-quic): the page still opens, over TCP ==='
        & ipconfig.exe /flushdns 2>&1 | Out-Null
        $r = Invoke-Engine-Case 's6b' $quicArgs @()
        if ($r.B) {
            $mod = Get-Stat $r.X 'modified'
            $qd = Get-Stat $r.X 'quic_dropped'
            $h2 = $r.B.Net.H2Discord
            # 'modified' counts rewritten TCP hellos only; the h2 session shows the main document came over TCP.
            $pass = $r.B.Opened -and $h2 -and ($mod -ge 1) -and ($qd -ge 1) -and $r.X.CleanStop
            Add-Summary '6b. QUIC allowed, TCP fallback' 'opens over TCP (h2), modified >= 1, quic_dropped >= 1' "opened=$($r.B.Opened), h2=$h2, modified=$mod, quic_dropped=$qd, sim blocked=$($r.X.SimBlocked)" $(if ($pass) { 'PASS' } else { 'FAIL' })
            $helloEvidence.Add(@{ Id = '6b. QUIC allowed, TCP fallback'; Hello = $r.B.Net.HelloMin; Modified = $mod; Opened = $r.B.Opened })
        } else { Add-Summary '6b. QUIC allowed, TCP fallback' 'opens over TCP' 'engine/sim did not start' 'FAIL' }
    } else {
        Add-Line '=== 6b. NOT RUN (the any-segment baseline did not fail) ==='
        Add-Summary '6b. QUIC allowed, TCP fallback' 'opens over TCP (h2), modified >= 1, quic_dropped >= 1' 'not run: baseline did not fail' 'INVALID'
    }

    # 7. IPv6
    Add-Line ''
    Add-Line '=== 7. IPv6 ==='
    $v6 = $null
    try { $v6 = ([System.Net.Dns]::GetHostAddresses('discord.com') | Where-Object { $_.AddressFamily -eq 'InterNetworkV6' } | Select-Object -First 1) } catch {}
    $v6Works = $false
    if ($v6) {
        $code = (& curl.exe -6 -s -o NUL --max-time 8 -w '%{http_code}' https://discord.com 2>$null)
        $v6Works = ($LASTEXITCODE -eq 0) -and ($code -match '^[1-5]\d\d$')
        Add-Line "    curl -6 https://discord.com -> exit $LASTEXITCODE, http $code"
    } else { Add-Line '    discord.com has no AAAA answer here, or this PC has no IPv6 route' }
    if (-not $v6Works) {
        Add-Line '    IPv6 does not work on this PC: SKIPPED (not a PASS)'
        Add-Summary '7. IPv6' 'opens over IPv6' 'SKIPPED: no working IPv6' 'SKIPPED'
    } elseif (-not $baseAny) {
        Add-Line '    NOT RUN (the any-segment baseline did not fail)'
        Add-Summary '7. IPv6' 'opens over IPv6, engine modified >= 1' 'not run: baseline did not fail' 'INVALID'
    } else {
        $rule = "MAP discord.com [$($v6.IPAddressToString)]"
        $v6Args = Get-EngineArgs 'split-sni' 'targeted' 'any-segment'
        $r = Invoke-Engine-Case 's7' $v6Args ($TcpOnly + @("--host-resolver-rules=$rule")) @($v6.IPAddressToString)
        if ($r.B) {
            $mod = Get-Stat $r.X 'modified'
            $pass = $r.B.Opened -and $r.B.Net.V6Connect -and ($mod -ge 1) -and $r.X.CleanStop
            Add-Summary '7. IPv6' 'opens over IPv6, engine modified >= 1' "opened=$($r.B.Opened), connected over IPv6=$($r.B.Net.V6Connect), modified=$mod" $(if ($pass) { 'PASS' } else { 'FAIL' })
            $helloEvidence.Add(@{ Id = '7. IPv6'; Hello = $r.B.Net.HelloMin; Modified = $mod; Opened = $r.B.Opened })
        } else { Add-Summary '7. IPv6' 'opens over IPv6' 'engine/sim did not start' 'FAIL' }
    }

    # 8. clean end and the reverse check: with nothing in the way, QUIC is really used
    Add-Line ''
    Add-Line '=== 8. engine off again, no simulator, QUIC allowed (reverse check: QUIC is really used) ==='
    Start-Sleep -Seconds 1
    $left = @(Get-Process -Name 'karasu-dpi-cli' -ErrorAction SilentlyContinue)
    Add-Line "    karasu-dpi processes left: $($left.Count)"
    $b8 = Invoke-Browser 's8' @()
    Show-Browser $b8
    $quicUsed = $b8.Net.QuicEvents -ge $MinQuicEvents
    Add-Summary '8. engine off, QUIC allowed' "no karasu process left, discord.com opens, QUIC used (>= $MinQuicEvents QUIC events)" "processes=$($left.Count), opened=$($b8.Opened), QUIC events=$($b8.Net.QuicEvents), h2 session for discord.com=$($b8.Net.H2Discord) (informational)" $(if (($left.Count -eq 0) -and $b8.Opened -and $quicUsed) { 'PASS' } else { 'FAIL' })
    }
} catch {
    Add-Line ''
    Add-Line "!! SCRIPT ERROR: $($_.Exception.Message)"
    Add-Summary 'script' 'no error' $_.Exception.Message 'FAIL'
} finally {
    if ($holdListener) { try { $holdListener.Stop() } catch {} }
    foreach ($t in @($taskNames)) { Remove-Task $t }
    Get-Process -Name 'karasu-dpi-cli' -ErrorAction SilentlyContinue | ForEach-Object { try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch {} }
    if (Test-Path $work) { Stop-ProfileProcesses $work; Remove-DirQuiet $work }
    Restore-Cache
}

if (-not $OnlyAuto) {
# ---- the multi-segment claim ----
Add-Line ''
Add-Line '=== Multi-segment ClientHello evidence ==='
# Only discord sockets count (see Get-NetLogInfo), and the SMALLEST discord hello of a scenario must exceed one segment.
$proven = @($helloEvidence | Where-Object { $_.Opened -and $_.Modified -ge 1 -and $_.Hello -gt $MinMultiSegmentBytes })
if ($helloEvidence.Count -eq 0) {
    Add-Line '    no engine scenario ran: NOT PROVEN'
    Add-Summary 'multi-segment path' 'discord hello > one segment and modified >= 1' 'NOT PROVEN: no engine scenario ran' 'NOT PROVEN'
} elseif ($proven.Count -gt 0) {
    $best = ($proven | Sort-Object { $_.Hello } -Descending | Select-Object -First 1)
    Add-Line "    PROVEN: every ClientHello the browser wrote to discord sockets was at least $($best.Hello) bytes (> $MinMultiSegmentBytes bytes, more than one TCP segment) and the engine rewrote hellos in $($proven.Count) scenario(s), e.g. $($best.Id) (modified=$($best.Modified))."
    Add-Summary 'multi-segment path' "discord hello > $MinMultiSegmentBytes bytes and modified >= 1" "smallest discord hello $($best.Hello) bytes, modified=$($best.Modified) ($($best.Id))" 'PASS'
} else {
    $max = ($helloEvidence | Measure-Object -Property Hello -Maximum).Maximum
    if ($max -gt 0 -and $max -le $MinMultiSegmentBytes) {
        Add-Line "    The ClientHello the browser wrote to discord sockets was only $max bytes: it fits ONE segment. The multi-segment path was NOT exercised: NOT PROVEN."
        Add-Summary 'multi-segment path' "discord hello > $MinMultiSegmentBytes bytes and modified >= 1" "NOT PROVEN: hello $max bytes fits one segment" 'NOT PROVEN'
    } else {
        Add-Line '    No ClientHello to a discord address was found in the net logs of a passing engine scenario: NOT PROVEN.'
        Add-Summary 'multi-segment path' "discord hello > $MinMultiSegmentBytes bytes and modified >= 1" 'NOT PROVEN: no discord hello size from the net log, or no passing engine scenario' 'NOT PROVEN'
    }
}
Add-Line '    Caveat: the net log shows what the browser WROTE, not the segments on the wire. With large-send offload WinDivert may see'
Add-Line '    one oversized packet; this shows that a hello larger than one MSS was rewritten, not how the NIC would have cut it.'
}

# Summary (in the order the scenarios ran)
$failed = @($summary | Where-Object { $_.Verdict -eq 'FAIL' })
$invalidCore = @($summary | Where-Object { $_.Verdict -eq 'INVALID' -and $_.Core })
$invalidInfo = @($summary | Where-Object { $_.Verdict -eq 'INVALID' -and -not $_.Core })
$notes = @()
if (@($summary | Where-Object { $_.Verdict -eq 'SKIPPED' }).Count -gt 0) { $notes += 'some scenarios SKIPPED' }
if (@($summary | Where-Object { $_.Verdict -eq 'NOT PROVEN' }).Count -gt 0) { $notes += 'multi-segment claim NOT PROVEN' }
if ($invalidInfo.Count -gt 0) { $notes += 'first-segment rows INVALID (its baseline did not fail; informational, run again if you need them)' }
Add-Line ''
Add-Line '=== SUMMARY ==='
$table = ($summary | Select-Object Step, Expected, Actual, Verdict | Format-Table -AutoSize -Wrap | Out-String -Width 240)
foreach ($l in ($table -split "`r?`n")) { if ($l.Trim()) { Add-Line $l } }
$exitCode = 0
if ($failed.Count -gt 0) {
    Add-Line 'OVERALL: FAIL'
    $exitCode = 1
} elseif ($summary.Count -eq 0 -or $invalidCore.Count -gt 0) {
    Add-Line 'OVERALL: INVALID (a baseline did not fail or a prerequisite is missing: nothing is proven, this is NOT a pass)'
    $exitCode = 3
} else {
    Add-Line ('OVERALL: PASS' + $(if ($notes.Count) { ' (' + ($notes -join '; ') + ')' } else { '' }))
}
[System.IO.File]::WriteAllLines($report, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Report written to $report"
if (-not $NoPause) { Read-Host 'Press Enter to close' }
exit $exitCode
