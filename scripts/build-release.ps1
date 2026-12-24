# Builds the release exe and packs it into target\package: the installer
# (karasu-dpi-<version>-setup.exe) and karasu-dpi-<version>.zip, each with its SHA-256.
# The installer is made by the packer of the karasu-setup project, which lies beside the project
# folder unless -SetupProject says otherwise; without that project only the ZIP is made. Publishes
# nothing.
param([string]$SetupProject)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
# Before the folder changes: a relative -SetupProject means relative to where this was called.
$asked = [bool]$SetupProject
if (-not $asked) { $SetupProject = Join-Path $root '..\..\karasu-setup' }
if (Test-Path -LiteralPath (Join-Path $SetupProject 'pack\Cargo.toml')) {
    $SetupProject = (Resolve-Path -LiteralPath $SetupProject).Path
} elseif ($asked) {
    throw "no installer project at '$SetupProject'"
} else {
    $SetupProject = $null
}
$previousRustFlags = $env:CARGO_ENCODED_RUSTFLAGS
$previousBuildTarget = $env:CARGO_BUILD_TARGET
$stage = $null
Push-Location $root
try {
    $version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
    $definition = Join-Path $root 'packaging\karasu-dpi.toml'
    $defined = (Select-String -Path $definition -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
    if ($defined -ne $version) { throw "packaging\karasu-dpi.toml says $defined, Cargo.toml $version" }
    # The same flags as .cargo/config.toml (this variable replaces them), plus: no folder names of
    # this PC in the exe. The last one that matches counts, so the project folder comes last.
    $sep = [char]0x1f
    $env:CARGO_ENCODED_RUSTFLAGS = '-C', 'target-feature=+crt-static', "--remap-path-prefix=$env:USERPROFILE=~", "--remap-path-prefix=$root=." -join $sep
    # The exe must be where it is looked for, whatever this PC has set up for cargo: --target-dir
    # beats CARGO_TARGET_DIR and the configuration, and no build target adds a folder. An earlier
    # exe is deleted first, so that it can never pass for the one built now.
    $env:CARGO_BUILD_TARGET = $null
    $targetDir = Join-Path $root 'target'
    $exePath = Join-Path $targetDir 'release\karasu-dpi.exe'
    if (Test-Path -LiteralPath $exePath) { Remove-Item -LiteralPath $exePath -Force }
    cargo build --release --locked --target-dir $targetDir --bin karasu-dpi
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
    if (-not (Test-Path -LiteralPath $exePath)) { throw "cargo did not build $exePath" }
    $exe = Get-Item -LiteralPath $exePath
    if ($exe.VersionInfo.ProductVersion -ne $version -or $exe.VersionInfo.FileVersion -ne $version) {
        throw "Windows version resource does not match Cargo.toml ($version)"
    }
    $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($exePath))
    foreach ($bad in 'VCRUNTIME', 'MSVCP1', 'api-ms-win-crt', "Users\$env:USERNAME", $root.Replace("$env:USERPROFILE\", '')) {
        if ($text.IndexOf($bad, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw "the exe contains '$bad'" }
    }
    $name = "karasu-dpi-$version"
    $packageRoot = Join-Path $root 'target\package'
    New-Item -ItemType Directory -Force $packageRoot | Out-Null
    $stage = Join-Path $packageRoot ('.stage-' + [Guid]::NewGuid().ToString('N'))
    $dir = Join-Path $stage $name
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item $exePath, LICENSE, THIRD_PARTY_NOTICES.txt, README.md, README.tr.md $dir
    New-Item -ItemType Directory "$dir\docs" | Out-Null  # the READMEs link to it there
    Copy-Item docs\TROUBLESHOOTING.md "$dir\docs"
    $stagedZip = "$dir.zip"
    Compress-Archive -LiteralPath $dir -DestinationPath $stagedZip
    $hash = (Get-FileHash $stagedZip -Algorithm SHA256).Hash.ToLower()
    "$hash  $name.zip" | Out-File "$stagedZip.sha256" -Encoding ascii
    $zip = Join-Path $packageRoot "$name.zip"
    Move-Item -LiteralPath $stagedZip -Destination $zip -Force
    Move-Item -LiteralPath "$stagedZip.sha256" -Destination "$zip.sha256" -Force
    Write-Host "Packed $zip"
    Write-Host "SHA-256 $hash"

    # The installer, from the same folder of files as the ZIP.
    $setupName = "$name-setup.exe"
    foreach ($old in $setupName, "$setupName.sha256") {
        $path = Join-Path $packageRoot $old
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    if (-not $SetupProject) {
        Write-Warning 'No installer project (use -SetupProject): only the ZIP was made.'
        return
    }
    $built = (Get-FileHash $exe.FullName -Algorithm SHA256).Hash
    if ((Get-FileHash "$dir\karasu-dpi.exe" -Algorithm SHA256).Hash -ne $built) { throw 'the exe to pack is not the one built' }
    $setupOut = Join-Path $stage 'setup'
    # The packer sets the flags of the installer itself.
    $env:CARGO_ENCODED_RUSTFLAGS = $previousRustFlags
    Push-Location -LiteralPath $SetupProject  # for its .cargo\config.toml
    try {
        cargo run --release --locked --target-dir (Join-Path $SetupProject 'target') -p karasu-pack -- --definition $definition --files $dir --icon "$root\res\karasu-dpi.ico" --out $setupOut
        if ($LASTEXITCODE -ne 0) { throw 'making the installer failed' }
    } finally {
        Pop-Location
    }
    if ((Get-FileHash "$dir\karasu-dpi.exe" -Algorithm SHA256).Hash -ne $built) { throw 'the packed exe changed' }
    foreach ($file in $setupName, "$setupName.sha256") {
        Move-Item -LiteralPath (Join-Path $setupOut $file) -Destination (Join-Path $packageRoot $file) -Force
    }
    Write-Host "Packed $(Join-Path $packageRoot $setupName)"
    Write-Host (Get-Content -LiteralPath (Join-Path $packageRoot "$setupName.sha256"))
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $previousRustFlags
    $env:CARGO_BUILD_TARGET = $previousBuildTarget
    if ($stage -and (Test-Path -LiteralPath $stage)) {
        $resolvedStage = (Resolve-Path -LiteralPath $stage).Path
        $resolvedRoot = (Resolve-Path -LiteralPath $packageRoot).Path
        if ([IO.Path]::GetDirectoryName($resolvedStage) -eq $resolvedRoot -and
            [IO.Path]::GetFileName($resolvedStage) -match '^\.stage-[0-9a-f]{32}$') {
            Remove-Item -LiteralPath $resolvedStage -Recurse -Force
        }
    }
    Pop-Location
}
