# Runs the release exe elevated, then prints its exit code and the tail of the newest log.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\smoke-admin.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\karasu-dpi-cli.exe'
if (-not (Test-Path $exe)) { Write-Error "Missing $exe - run 'cargo build --release' first."; exit 1 }

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $p = Start-Process powershell -Verb RunAs -Wait -PassThru -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit $p.ExitCode
}

# The release exe runs inside an elevated shell, so it does not prompt again.
$p = Start-Process -FilePath $exe -Wait -PassThru -WorkingDirectory $root
Write-Host "Exit code: $($p.ExitCode)"
$logDir = Join-Path $env:ProgramData 'KarasuDPI\logs'
$log = Get-ChildItem $logDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if ($log) {
    Write-Host "--- last 20 lines of $($log.FullName) ---"
    Get-Content $log.FullName -Tail 20
} else {
    Write-Host "No log files in $logDir"
}
Read-Host 'Press Enter to close'
exit $p.ExitCode
