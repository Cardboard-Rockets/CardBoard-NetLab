# Build and verify the actual Windows x64 NSIS setup plus optional portable ZIP.
param([switch]$NoBuild, [string]$OutputDir)
$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not $NoBuild) {
    cargo build --release --workspace --locked --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "Windows release build failed" }
}
$arguments = @("scripts/package-windows.py", "--target", "x86_64-pc-windows-msvc", "--portable-zip")
if ($OutputDir) { $arguments += @("--output-dir", $OutputDir) }
python @arguments
if ($LASTEXITCODE -ne 0) { throw "Windows setup packaging/verification failed" }
