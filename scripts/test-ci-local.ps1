param(
    [ValidateSet("debug", "release-fast", "release", "dist")]
    [string]$Profile = "debug",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

# Keep all tests and headless/SSR smoke checks deterministic and offline-safe
$env:WINMEDIC_DISABLE_UPDATE_CHECK = "1"

Write-Host "=== WinMedic Local CI Verification ===" -ForegroundColor Cyan

# ---------------------------------------------------------------------------
# [1/8] Pure-Rust Subprocess Compliance Check (crates/*/src/**/*.rs)
# ---------------------------------------------------------------------------
Write-Host "[1/8] Checking Pure-Rust subprocess compliance..."
$RustSourceFiles = Get-ChildItem -Path (Join-Path $RepoRoot "crates") -Recurse -Filter "*.rs" |
    Where-Object { $_.FullName -match '\\src\\' -and $_.FullName -notmatch '\\tests\\' }

$SpawnPatternDirect = '(?i)(?:Command::new|run_silent(?:_timeout|_utf8)?)\s*\(\s*"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|node(?:\.exe)?|npx(?:\.cmd)?|tsc|ts-node)"'
$SpawnPatternCmdShell = '(?is)(?:Command::new|run_silent(?:_timeout|_utf8)?)\s*\(\s*"cmd(?:\.exe)?"[^;]{0,300}"(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)'

$SpawnViolations = @()
foreach ($file in $RustSourceFiles) {
    $lines = Get-Content -Path $file.FullName -Encoding UTF8
    $strippedLines = foreach ($line in $lines) {
        $line -replace '//.*$', ''
    }
    $body = $strippedLines -join "`n"
    if ($body -match $SpawnPatternDirect -or $body -match $SpawnPatternCmdShell) {
        $SpawnViolations += $file.FullName
    }
}
if ($SpawnViolations.Count -gt 0) {
    throw ("Pure-Rust subprocess violation(s) found in:`n - " + ($SpawnViolations -join "`n - "))
}
Write-Host "  OK: Zero forbidden Node/TypeScript/PowerShell spawns in crates/*/src/**/*.rs" -ForegroundColor Green

# ---------------------------------------------------------------------------
# [2/8] CSS Design-Token Check (assets/styles/app.css)
# ---------------------------------------------------------------------------
Write-Host "[2/8] Checking CSS design-token compliance (assets/styles/app.css)..."
$AppCssPath = Join-Path $RepoRoot "assets\styles\app.css"
if (-not (Test-Path $AppCssPath)) {
    throw "Missing CSS file: $AppCssPath"
}
$CssRaw = Get-Content -Path $AppCssPath -Raw -Encoding UTF8
$CssClean = [regex]::Replace($CssRaw, '/\*[\s\S]*?\*/', '')
$CssClean = [regex]::Replace($CssClean, 'url\([^)]*\)', '')
$CssViolations = @()
if ($CssClean -match '(?:^|[:\s,(])#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\b') {
    $CssViolations += "hardcoded hex color literal"
}
if ($CssClean -match '(?i)\b(?:rgb|rgba|hsl|hsla)\s*\(') {
    $CssViolations += "hardcoded rgb/hsl color function"
}
if ($CssViolations.Count -gt 0) {
    throw ("CSS token violation(s) in assets/styles/app.css: " + ($CssViolations -join ", "))
}
Write-Host "  OK: assets/styles/app.css uses var(--wm-*) tokens only" -ForegroundColor Green

# ---------------------------------------------------------------------------
# [3/8] Slug-Exact Repository URL Audit (ImNotJavad/WinMedic)
# ---------------------------------------------------------------------------
Write-Host "[3/8] Auditing repository URLs for stale slugs..."
$LegacySlugOne = "WinMedic" + "/WinMedic"
$LegacySlugTwo = "javad" + "/WinCleener"
$LegacySlugPattern = "(?i)(?<![A-Za-z0-9_-])(?:$([regex]::Escape($LegacySlugOne))|$([regex]::Escape($LegacySlugTwo)))(?![A-Za-z0-9_-])"

$AuditFiles = @()
foreach ($dir in @("crates", "packaging", "scripts", ".github", "docs")) {
    $dirPath = Join-Path $RepoRoot $dir
    if (Test-Path $dirPath) {
        $AuditFiles += Get-ChildItem -Path $dirPath -Recurse -File | Where-Object {
            $_.Extension -notin @(".png", ".jpg", ".jpeg", ".ico", ".exe", ".msi", ".zip", ".sqlite")
        }
    }
}
foreach ($rootDoc in @("README.md", "README.fa.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "Cargo.toml")) {
    $p = Join-Path $RepoRoot $rootDoc
    if (Test-Path $p) {
        $AuditFiles += Get-Item -Path $p
    }
}

$SlugViolations = @()
foreach ($f in $AuditFiles) {
    $text = Get-Content -Path $f.FullName -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
    if ($null -ne $text -and $text -match $LegacySlugPattern) {
        $SlugViolations += $f.FullName
    }
}
if ($SlugViolations.Count -gt 0) {
    throw ("Stale repository slug(s) found in:`n - " + ($SlugViolations -join "`n - "))
}
Write-Host "  OK: Zero stale repository URL slugs (WinMedic -> ImNotJavad/WinMedic)" -ForegroundColor Green

# ---------------------------------------------------------------------------
# [4/8] Workspace Clippy (-D warnings)
# ---------------------------------------------------------------------------
Write-Host "[4/8] Running cargo clippy --workspace --all-targets -- -D warnings..."
cargo clippy --workspace --all-targets -- -D warnings
if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed" }

# ---------------------------------------------------------------------------
# [5/8] Workspace Tests
# ---------------------------------------------------------------------------
Write-Host "[5/8] Running cargo test --workspace..."
cargo test --workspace
if ($LASTEXITCODE -ne 0) { throw "cargo test --workspace failed" }

# ---------------------------------------------------------------------------
# [6/8] Optional ARM64 Cross-Check
# ---------------------------------------------------------------------------
Write-Host "[6/8] Checking optional aarch64-pc-windows-msvc target..."
$InstalledTargets = & rustup target list --installed 2>$null
if ($LASTEXITCODE -eq 0 -and ($InstalledTargets -contains "aarch64-pc-windows-msvc")) {
    cargo check -p winmedic-core -p winmedic-platform --target aarch64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw "ARM64 cross-check failed" }
    Write-Host "  OK: aarch64-pc-windows-msvc check passed" -ForegroundColor Green
} else {
    Write-Host "  SKIP: aarch64-pc-windows-msvc target not installed (install via: rustup target add aarch64-pc-windows-msvc)" -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# [7/8] Build Binary & Headless CLI Verification
# ---------------------------------------------------------------------------
if (-not $SkipBuild) {
    Write-Host "[7/8] Building winmedic ($Profile) for CLI & SSR checks..."
    if ($Profile -eq "debug") {
        cargo build -p winmedic
    } elseif ($Profile -eq "release") {
        cargo build -p winmedic --release
    } else {
        cargo build -p winmedic --profile $Profile
    }
    if ($LASTEXITCODE -ne 0) { throw "cargo build -p winmedic ($Profile) failed" }
} else {
    Write-Host "[7/8] Skipping build (-SkipBuild); using existing $Profile binary..."
}

$ExePath = Join-Path $RepoRoot "target\$Profile\winmedic.exe"
if (-not (Test-Path $ExePath)) {
    throw "Missing winmedic binary at $ExePath"
}

Write-Host "  Verifying --version..."
$VersionOut = (& $ExePath --version | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw "--version exited with code $LASTEXITCODE" }
if ($VersionOut -notmatch '2\.3\.0') { throw "Unexpected --version output: $VersionOut" }
Write-Host "    $VersionOut"

foreach ($cliArgs in @(
    @("--capabilities", "--json"),
    @("--check-space", "--threshold-gb", "15", "--json"),
    @("--scan", "--json"),
    @("--auto-clean", "--dry-run", "--json")
)) {
    $label = $cliArgs -join " "
    Write-Host "  Verifying $label..."
    $jsonText = (& $ExePath @cliArgs | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "CLI command '$label' exited with code $LASTEXITCODE" }
    $null = $jsonText | ConvertFrom-Json
}
Write-Host "  OK: Headless CLI checks passed" -ForegroundColor Green

# ---------------------------------------------------------------------------
# [8/8] SSR --render-preview Verification (EN/FA + Dark/Light)
# ---------------------------------------------------------------------------
Write-Host "[8/8] Verifying SSR --render-preview (EN/FA + Dark/Light)..."
$SsrTempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("winmedic-ssr-ci-" + [guid]::NewGuid().ToString("N"))
try {
    & $ExePath --render-preview $SsrTempDir | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "--render-preview exited with code $LASTEXITCODE" }

    $ExpectedSsr = @(
        @{ File = "en-dark-overview.html"; Dir = 'dir="ltr"'; Extra = 'class="dark"' },
        @{ File = "en-light-overview.html"; Dir = 'dir="ltr"'; Extra = 'var(--wm-' },
        @{ File = "fa-rtl-dark-overview.html"; Dir = 'dir="rtl"'; Extra = 'class="dark"' },
        @{ File = "en-dark-settings.html"; Dir = 'dir="ltr"'; Extra = 'var(--wm-' },
        @{ File = "fa-rtl-dark-settings.html"; Dir = 'dir="rtl"'; Extra = 'var(--wm-' }
    )

    foreach ($item in $ExpectedSsr) {
        $htmlPath = Join-Path $SsrTempDir $item.File
        if (-not (Test-Path $htmlPath)) {
            throw "Missing SSR preview output: $htmlPath"
        }
        $html = Get-Content -Path $htmlPath -Raw -Encoding UTF8
        if ([string]::IsNullOrWhiteSpace($html) -or $html.Length -lt 500) {
            throw "SSR preview output looks empty/broken: $($item.File)"
        }
        if ($html -notmatch [regex]::Escape($item.Dir)) {
            throw "SSR preview $($item.File) missing $($item.Dir)"
        }
        if ($html -notmatch [regex]::Escape($item.Extra)) {
            throw "SSR preview $($item.File) missing $($item.Extra)"
        }
        if ($html -notmatch 'var\(--wm-') {
            throw "SSR preview $($item.File) missing CSS design tokens"
        }
    }
    Write-Host "  OK: SSR previews verified (EN/FA + Dark/Light)" -ForegroundColor Green
}
finally {
    if (Test-Path $SsrTempDir) {
        Remove-Item -Path $SsrTempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "=== All Local CI Checks Passed ===" -ForegroundColor Green
