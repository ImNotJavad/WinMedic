param(
    [string]$Version = "2.0.0",
    [switch]$SkipTests,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

Write-Host "=== WinMedic v$Version Release Packager ===" -ForegroundColor Cyan

if (-not $SkipTests) {
    Write-Host "[1/4] Running cargo clippy & cargo test..."
    cargo clippy --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "clippy failed" }
    cargo test
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
}

if (-not $SkipBuild) {
    Write-Host "[2/4] Building release binary..."
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed" }
}

$ReleaseExe = Join-Path $RepoRoot "target\release\winmedic.exe"
if (-not (Test-Path $ReleaseExe)) {
    throw "Missing release binary: $ReleaseExe"
}

$DistDir = Join-Path $RepoRoot "dist"
if (Test-Path $DistDir) {
    Remove-Item -Path $DistDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# 1. Portable single EXE
$PortableExe = Join-Path $DistDir "WinMedic-$Version-portable-x64.exe"
Copy-Item -Path $ReleaseExe -Destination $PortableExe -Force

# 2. Portable ZIP bundle
$StageDir = Join-Path $DistDir "_portable_stage"
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
Copy-Item -Path $ReleaseExe -Destination (Join-Path $StageDir "winmedic.exe") -Force
if (Test-Path (Join-Path $RepoRoot "README.md")) {
    Copy-Item -Path (Join-Path $RepoRoot "README.md") -Destination $StageDir -Force
}
if (Test-Path (Join-Path $RepoRoot "README.fa.md")) {
    Copy-Item -Path (Join-Path $RepoRoot "README.fa.md") -Destination $StageDir -Force
}
if (Test-Path (Join-Path $RepoRoot "LICENSE")) {
    Copy-Item -Path (Join-Path $RepoRoot "LICENSE") -Destination $StageDir -Force
}
$PortableZip = Join-Path $DistDir "WinMedic-$Version-x64-portable.zip"
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $PortableZip -CompressionLevel Optimal -Force
Remove-Item -Path $StageDir -Recurse -Force

# 3. Optional installers if toolchains are installed
$Iscc = Get-Command iscc -ErrorAction SilentlyContinue
if ($null -ne $Iscc) {
    Write-Host "[3/4] Building Inno Setup installer..."
    & $Iscc.Source (Join-Path $RepoRoot "packaging\inno\winmedic.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed" }
} else {
    Write-Host "[3/4] Skipping Inno Setup (iscc not installed)." -ForegroundColor Yellow
}

$Makensis = Get-Command makensis -ErrorAction SilentlyContinue
if ($null -ne $Makensis) {
    Write-Host "[3/4] Building NSIS installer..."
    & $Makensis.Source (Join-Path $RepoRoot "packaging\nsis\winmedic.nsi")
    if ($LASTEXITCODE -ne 0) { throw "NSIS build failed" }
} else {
    Write-Host "[3/4] Skipping NSIS (makensis not installed)." -ForegroundColor Yellow
}

$Wix = Get-Command wix -ErrorAction SilentlyContinue
if ($null -ne $Wix) {
    Write-Host "[3/4] Building WiX v4 MSI installer..."
    $MsiOut = Join-Path $DistDir "WinMedic-$Version-x64.msi"
    & $Wix.Source build (Join-Path $RepoRoot "packaging\wix\main.wxs") -o $MsiOut
    if ($LASTEXITCODE -ne 0) { throw "WiX MSI build failed" }
} else {
    Write-Host "[3/4] Skipping WiX MSI (wix not installed)." -ForegroundColor Yellow
}

# 4. SHA256 Checksums
Write-Host "[4/4] Generating SHA256SUMS.txt..."
$Artifacts = Get-ChildItem -Path $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | Sort-Object Name
$Lines = foreach ($f in $Artifacts) {
    $hash = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($f.Name)"
}
$ChecksumPath = Join-Path $DistDir "SHA256SUMS.txt"
$Lines | Set-Content -Path $ChecksumPath -Encoding UTF8

Write-Host "Release artifacts ready in $DistDir :" -ForegroundColor Green
$Lines | ForEach-Object { Write-Host "  $_" }
