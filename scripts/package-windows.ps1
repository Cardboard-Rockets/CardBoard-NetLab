# Produce the portable x64 package. No installation or administrative access.
param([switch]$NoBuild)
$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not $NoBuild) {
    cargo build --release --workspace --locked --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "Windows release build failed" }
}
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path (Get-Location) "target" }
$release = Join-Path $target "x86_64-pc-windows-msvc/release"
$packages = Join-Path $target "packages"
$folder = Join-Path $packages "CardBoard-NetLab-windows-x86_64"
$zip = "$folder.zip"
New-Item -ItemType Directory -Path $folder -Force | Out-Null
Copy-Item (Join-Path $release "netlab-desktop.exe") (Join-Path $folder "CardBoard NetLab.exe") -Force
Copy-Item (Join-Path $release "netlab.exe") $folder -Force
Copy-Item README.md,LICENSE,NOTICE $folder -Force
Copy-Item apps/desktop/assets/netlab.ico $folder -Force
cargo metadata --format-version 1 --locked --offline --filter-platform x86_64-pc-windows-msvc | python scripts/collect-windows-notices.py (Join-Path $folder "Third-party-notices")
if ($LASTEXITCODE -ne 0) { throw "Dependency notice collection failed" }
Compress-Archive -Path "$folder/*" -DestinationPath $zip -Force
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
"$hash  $([IO.Path]::GetFileName($zip))" | Set-Content "$zip.sha256" -Encoding Ascii
Write-Host "Portable ZIP: $zip"
