$ErrorActionPreference = "Stop"

# 1. Prefer Visual Studio MSVC if available
$vsCandidates = @(
    "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
    "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat"
)
$vcvars = $vsCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($vcvars) {
    Write-Host "[WinMedic] Using Visual Studio MSVC environment: $vcvars" -ForegroundColor Cyan
    cmd /c "`"$vcvars`" && npx tauri build"
    exit $LASTEXITCODE
}

# 2. Fallback to LLVM-MinGW + Rust gnullvm toolchain (no Visual Studio needed)
$llvmPkg = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\MartinStorsjo.LLVM-MinGW.UCRT*" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($llvmPkg) {
    $llvmBin = Get-ChildItem $llvmPkg.FullName -Directory -Recurse -Filter "bin" -Depth 2 -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($llvmBin) {
        $env:PATH = "$($llvmBin.FullName);$env:PATH"
        Write-Host "[WinMedic] Using LLVM-MinGW toolchain: $($llvmBin.FullName)" -ForegroundColor Cyan
    }
}

$env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnullvm"
npx tauri build
exit $LASTEXITCODE
