# Changelog

All notable changes to **WinMedic** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

## [2.3.0] - 2026-12-27

Unified Pure-Rust Dioxus 0.7 workspace release targeting `ImNotJavad/WinMedic`.

### Added
- **In-App GitHub Update Alerts (`ImNotJavad/WinMedic`):**
  - Startup and manual update checks against `https://api.github.com/repos/ImNotJavad/WinMedic/releases/latest` (configurable via `auto_check_updates` and `WINMEDIC_DISABLE_UPDATE_CHECK=1`).
  - Shared `AppCtx` update status with toast notifications, a dismissible top update banner with navigation/open-release buttons, and a Sidebar navigation badge on `Settings & History`.
  - Validated `open_external_url` helper (`https://`-only allowlist).
- **CLI & Startup Enhancements:**
  - `--version` / `-V` CLI flag (supports `--json`).
  - `--minimized` startup flag (used by Inno Setup startup Run registration).
- **Local CI & Packaging Tooling:**
  - Added `scripts/test-ci-local.ps1` covering Pure-Rust subprocess compliance, CSS `var(--wm-*)` token audit, repository slug audit, `cargo clippy`, `cargo test --workspace`, headless CLI smoke checks, and EN/FA Dark/Light SSR preview verification.
  - Updated `scripts/build-release.ps1` with automatic `ISCC.exe` and `wix.exe` discovery, `AppVersion` propagation, and `SHA256SUMS.txt` generation.

### Fixed
- **Windows Native TLS Startup Stability (`ureq 3.x`):** Explicitly configured `TlsProvider::NativeTls` + `RootCerts::PlatformVerifier` (Windows SChannel) via a shared `build_https_agent` helper for both GitHub Release update checks and opt-in OSV.dev queries, preventing startup panics when `rustls` is disabled, backed by an offline loopback TLS regression test.
- **Windows WebView2 Isolation:** Configured per-elevation `UserDataFolder` (`WebView2` vs `WebView2-admin` under `%LOCALAPPDATA%\WinMedic`) to prevent `E_ACCESSDENIED` or profile collisions under `Program Files` and elevated sessions.
- **Tray Exit Handling:** Marked clean shutdown before exiting from the system tray menu.
- **Installer Validation & Scope:**
  - Fixed WiX v4 MSI **ICE38** (`KeyPath="yes"` on HKCU `<RegistryValue>`) and **ICE64** (`<RemoveFolder>` for `INSTALLFOLDER` and `ProgramsDir`), plus parameterized `$(var.AppVersion).0`.
  - Updated Inno Setup 6 script to `{autopf}\WinMedic`, `Root: HKA` registry scope, `--minimized` startup command, and `ImNotJavad/WinMedic` metadata.
  - Synchronized unified `2.3.0` version and `ImNotJavad/WinMedic` URLs across Cargo workspace, UI, NSIS, Scoop, WinGet, workflows, and documentation.

## [1.0.0] - 2026-12-20

Initial public open-source release of **WinMedic**.

### Added
- **Windows Core Health Engine:**
  - Native Win32 Service Control Manager audit & 1-click repair for critical Windows services with automatic `.reg` service backup.
  - Native Win32 Event Log (`wevtapi` / `EvtQuery`) root-cause analyzer (~12–15 ms warm latency) with surgical fix cards for failing boot services, disabled service dependencies, and Firewall config errors, plus `.evtx` archive/clear and custom baseline timestamps.
  - Live-streaming `sfc /scannow` and `DISM /Online /Cleanup-Image /RestoreHealth` progress tracking, `CBS.log` integrity checks, Windows Update reset, BSOD minidump detection, pending reboot notice, and Drive `C:` free space monitoring.
- **Safety-First Registry Cleaner:**
  - Scans Broken Startup (`Run`/`RunOnce`), Orphaned Uninstall entries, Stale MUI Cache, Obsolete AppCompat History, Orphaned App Paths, and Invalid Third-Party Shared DLLs.
  - Per-entry checkboxes, fixed-drive verification (`DRIVE_FIXED`), strict system/MSI allowlists, and mandatory `.reg` export before any deletion.
- **Deep Temp & Cache Cleanup:**
  - Cleans User `%TEMP%`, `C:\Windows\Temp`, WER/CrashDumps, Browser Temp Caches (Edge/Chrome/Brave/Vivaldi/Firefox cache only — never cookies/passwords/history), DirectX/GPU Shader Caches, Delivery Optimization, optional Prefetch, and rotated Windows logs.
  - Strips `Read-Only` attributes inside verified temp paths, performs bottom-up empty subfolder sweeps, detects locking processes via Windows Restart Manager (`RmGetList`), and supports `MoveFileExW` delete-on-reboot queuing for locked temp files.
- **Smart Drive `C:` Cleanup & Deleted Leftovers:**
  - Orphaned Software Leftover detector across `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData\Roaming`, and `AppData\Local` with confidence scoring, Explorer shortcut, and Safe Trash (Move to Recycle Bin).
  - Root `C:\` driver installer remnant detection (`NVIDIA`, `AMD`, `Intel`, `SWSetup`, `Drivers`), Recycle Bin per-drive breakdown & empty, native COM `IShellLinkW` broken shortcut & dead Recent link cleanup, and `Windows.old` Disk Cleanup launcher.
  - **Drive `C:` Space Lens** showing top-15 largest folders/files.
- **Dedicated System & Dev Utilities:**
  - **Network & VPN Proxy Doctor** (stuck WinInet/WinHTTP proxy detection + 1-click Proxy/DNS/Winsock/TCP-IP resets).
  - **Developer Cache Cleaner** (`npm`, `Cargo`, `NuGet`, `Gradle`, `pip`, `VS Code` caches).
  - **Disk SMART & Device Manager Health** (native `CfgMgr32` faulty driver detection + disk health/temperature).
  - **Startup Toggle Manager** (Registry, Startup folders, and non-Microsoft Scheduled Tasks with reversible Enable/Disable toggles).
- **Safety, UX & Developer Diagnostics:**
  - Bilingual **English (LTR)** & **Persian (RTL)** interface with Dark/Light modes.
  - Dashboard **1-Click Safe Clean**, persistent **Ignore / Whitelist Manager**, **Backups & System Restore Points Manager**, and **Audit Action Log**.
  - **Developer Debug Console** with IPC call tracing, scanner timing profiler, skipped OS error & lock inspector, raw tool outputs, rotating `debug.log`, and PII-sanitized **Copy AI Debug Bundle**.
