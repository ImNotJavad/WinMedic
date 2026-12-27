param(
    [string]$Version = "2.3.0",
    [ValidateSet("release-fast", "release", "dist")]
    [string]$Profile = "release",
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [switch]$SkipTests,
    [switch]$SkipBuild,
    [switch]$PreserveDist
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

$RustTarget = if ($Arch -eq "arm64") { "aarch64-pc-windows-msvc" } else { "" }

Write-Host "=== WinMedic v$Version Release Packager (profile: $Profile | arch: $Arch) ===" -ForegroundColor Cyan

if (-not $SkipTests) {
    Write-Host "[1/4] Running workspace cargo clippy & cargo test..."
    cargo clippy --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "clippy failed" }
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed" }
}

if (-not $SkipBuild) {
    Write-Host "[2/4] Building '$Profile' binary for $Arch..."
    $buildArgs = @("build", "-p", "winmedic")
    if ($Profile -eq "release") {
        $buildArgs += "--release"
    } else {
        $buildArgs += @("--profile", $Profile)
    }
    if ($RustTarget -ne "") {
        $buildArgs += @("--target", $RustTarget)
    }
    & cargo @buildArgs
    if ($LASTEXITCODE -ne 0) { throw "cargo build ($Profile / $Arch) failed" }
}

$ReleaseExe = if ($RustTarget -ne "") {
    Join-Path $RepoRoot "target\$RustTarget\$Profile\winmedic.exe"
} else {
    Join-Path $RepoRoot "target\$Profile\winmedic.exe"
}
if (-not (Test-Path $ReleaseExe)) {
    throw "Missing '$Profile' ($Arch) binary: $ReleaseExe"
}

$DistDir = Join-Path $RepoRoot "dist"
if (-not $PreserveDist -and (Test-Path $DistDir)) {
    Remove-Item -Path $DistDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

# 1. Portable single EXE
$PortableExe = Join-Path $DistDir "WinMedic-$Version-portable-$Arch.exe"
Copy-Item -Path $ReleaseExe -Destination $PortableExe -Force

# 2. Portable ZIP bundle
$StageDir = Join-Path $DistDir "_portable_stage_$Arch"
if (Test-Path $StageDir) { Remove-Item -Path $StageDir -Recurse -Force }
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
$PortableZip = Join-Path $DistDir "WinMedic-$Version-$Arch-portable.zip"
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $PortableZip -CompressionLevel Optimal -Force
Remove-Item -Path $StageDir -Recurse -Force

# 3. Optional installers if toolchains are installed
$IsccPath = $null
$IsccCmd = Get-Command iscc -ErrorAction SilentlyContinue
if ($null -ne $IsccCmd) {
    $IsccPath = $IsccCmd.Source
} else {
    $IsccCandidates = @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )
    $IsccPath = $IsccCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
}

if ($null -ne $IsccPath) {
    Write-Host "[3/4] Building Inno Setup installer ($Arch) via $IsccPath..."
    & $IsccPath "/DMyAppExeSource=$ReleaseExe" "/DMyAppVersion=$Version" "/DMyAppArch=$Arch" (Join-Path $RepoRoot "packaging\inno\winmedic.iss")
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed" }
} else {
    Write-Host "[3/4] Skipping Inno Setup (ISCC.exe not installed)." -ForegroundColor Yellow
}

if ($Arch -eq "x64") {
    $Makensis = Get-Command makensis -ErrorAction SilentlyContinue
    if ($null -ne $Makensis) {
        Write-Host "[3/4] Building NSIS installer (x64)..."
        & $Makensis.Source "/DAPP_EXE_SOURCE=$ReleaseExe" "/DAPP_VERSION=$Version" (Join-Path $RepoRoot "packaging\nsis\winmedic.nsi")
        if ($LASTEXITCODE -ne 0) { throw "NSIS build failed" }
    } else {
        Write-Host "[3/4] Skipping NSIS (makensis not installed)." -ForegroundColor Yellow
    }

    $WixPath = $null
    $WixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if ($null -ne $WixCmd) {
        $WixPath = $WixCmd.Source
    } else {
        $DotnetWix = Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"
        if (Test-Path $DotnetWix) {
            $WixPath = $DotnetWix
        }
    }

    if ($null -ne $WixPath) {
        Write-Host "[3/4] Building WiX v4 MSI installer (x64) via $WixPath..."
        $MsiOut = Join-Path $DistDir "WinMedic-$Version-x64.msi"
        & $WixPath build -pdbtype none -d "AppVersion=$Version" -d "AppExeSource=$ReleaseExe" (Join-Path $RepoRoot "packaging\wix\main.wxs") -o $MsiOut
        if ($LASTEXITCODE -ne 0) { throw "WiX MSI build failed" }
    } else {
        Write-Host "[3/4] Skipping WiX MSI (wix.exe not installed)." -ForegroundColor Yellow
    }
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
