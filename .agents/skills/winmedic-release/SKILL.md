---
name: winmedic-release
description: >-
  End-to-end build, verification, packaging (Portable EXE/ZIP, Inno Setup 6, WiX v4 MSI),
  live non-demo smoke testing, and GitHub Release publishing checklist for WinMedic.
  Use when preparing, debugging, packaging, or publishing a WinMedic release.
---

# WinMedic Release & Verification Runbook

## 1. Local CI & Regression Suite
1. Run `.\scripts\test-ci-local.ps1` (enforces Pure-Rust audit, CSS `var(--wm-*)` tokens, `ImNotJavad/WinMedic` URL slugs, `cargo clippy --workspace --all-targets -- -D warnings`, all workspace tests including `test_https_agent_uses_native_tls_without_panicking`, ARM64 cross-check, CLI JSON, and EN/FA SSR previews).

## 2. Release Packaging (`dist/`)
1. Run `.\scripts\build-release.ps1 -Version <ver> -Profile release -Arch x64` (or `-Profile dist` for Fat LTO).
2. Verify `dist\SHA256SUMS.txt` matches every generated artifact (`portable-x64.exe`, `x64-portable.zip`, `x64-inno-setup.exe`, `x64.msi`).

## 3. Mandatory Real Live Launch Smoke Test (Non-Demo!)
Never rely solely on `--demo` or `WINMEDIC_DISABLE_UPDATE_CHECK=1`:
1. Record `%LOCALAPPDATA%\WinMedic\crash.log` byte length before launch.
2. Clear `WINMEDIC_DISABLE_UPDATE_CHECK` and launch the compiled release/portable EXE with **zero flags** so real startup WebView2 + GitHub HTTPS update checks execute.
3. Wait 6 seconds, confirm `HasExited -eq $false` and a valid `MainWindowTitle`, close cleanly, and assert `crash.log` byte length is unchanged.

## 4. GitHub Release & Showcase Sync
1. Keep `.github/workflows/release.yml` provisioning Inno Setup 6 + WiX v4 explicitly with `$LASTEXITCODE` checks.
2. Push `main` first and watch `ci.yml` (`x64` + `arm64`) pass before pushing tag `v<ver>`.
3. After `release.yml` finishes, verify `gh release view v<ver>`, update release notes with the user-friendly download table, verify repo About/README links match the new version, and download + SHA-256 verify the published portable EXE.
