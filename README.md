<div align="center">

# WinMedic

**Open-Source Windows Core Diagnostics, Safe Registry Cleaner & Deep System Cleanup Suite**

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011%20(x64)-0ea5e9?style=flat-square&logo=windows)](https://github.com)
[![Stack](https://img.shields.io/badge/Built%20With-Tauri%20v2%20%2B%20Rust%20%2B%20React-2563eb?style=flat-square&logo=rust)](https://tauri.app)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=flat-square)](./LICENSE)
[![Release](https://img.shields.io/badge/Version-v1.0.0-6366f1?style=flat-square)](./CHANGELOG.md)

[English](./README.md) • [فارسی (Persian)](./README.fa.md) • [Security & Safety](./SECURITY.md) • [Changelog](./CHANGELOG.md) • [Contributing](./CONTRIBUTING.md)

</div>

---

**WinMedic** is a lightweight, **100% offline**, zero-telemetry desktop utility built with **Tauri v2 (Rust + Win32 APIs + React + TypeScript)**. Instead of blindly deleting files or running opaque scripts, WinMedic diagnoses real Windows problems, explains every finding clearly in **English (LTR)** and **Persian (RTL)**, backs up affected registry keys and Event Logs automatically before any change, and lets you fix only what you approve.

<p align="center">
  <img src="./docs/screenshots/dashboard-en-dark.png" alt="WinMedic English Dark Dashboard" width="49%" />
  <img src="./docs/screenshots/dashboard-fa-dark.png" alt="WinMedic Persian RTL Dashboard" width="49%" />
</p>

---

## Key Features

### 1. Windows Core Health & Root-Cause Repair
- **Native Win32 Event Log Analyzer (`wevtapi`):** Queries System & Application Critical/Error events directly via Win32 `EvtQuery` (~12–15 ms, no PowerShell spawn), groups recurring root causes, and generates surgical fix cards for failing boot services, disabled service dependencies, and Firewall config errors.
- **Live-Streaming `SFC` & `DISM`:** Runs official `sfc /scannow` and `DISM /Online /Cleanup-Image /RestoreHealth` with real-time percentage progress streaming and `CBS.log` integrity checks.
- **Critical Services & Windows Update Repair:** Audits essential Windows services via native Win32 SCM, exports `.reg` service backups before adjustments, resets stuck `SoftwareDistribution\Download` caches, detects BSOD minidumps, and tracks pending reboots.
- **Event Log Baseline & `.evtx` Archiving:** Archive logs to `.evtx` backups before clearing (Admin) or set a non-destructive baseline timestamp (no Admin needed) so resolved historical errors stop reappearing.

### 2. Safety-First Registry Cleaner
- Detects **Broken Startup (`Run`/`RunOnce`)**, **Orphaned Software Uninstallers**, **Stale MUI Cache**, **Obsolete AppCompat History**, **Orphaned `App Paths`**, and **Invalid Third-Party `SharedDLLs`**.
- **Per-entry checkboxes** so you can inspect every single key/value and missing target path before acting.
- **Strict safety exclusions:** Ignores Microsoft System Components, MSI packages, `System32`/`WinSxS`, and unplugged external/network drives (`GetDriveTypeW == DRIVE_FIXED`).
- **Mandatory `.reg` Backup:** Exports every touched registry key before deletion; aborts immediately if backup fails. One-click restore is built into **Backups & Restore**.

### 3. Smart Drive `C:` Cleanup & Deep `Temp` Engine
- **Orphaned Software Leftovers Scanner:** Cross-references `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData\Roaming`, and `AppData\Local` against installed apps & services, displaying confidence level, size, last-modified date, **Open in Explorer**, and **Safe Trash (Move to Recycle Bin)**.
- **Root `C:\` Driver Extraction Remnants:** Spots leftover driver installer directories (`C:\NVIDIA`, `C:\AMD`, `C:\Intel`, `C:\SWSetup`, `C:\Drivers`).
- **Deep `Temp` Cleanup (`%TEMP%`, `C:\Windows\Temp`, WER/CrashDumps, Browser & GPU Shader Caches):**
  - Strips `Read-Only` attributes inside verified temp roots before removal.
  - Performs a bottom-up empty subfolder sweep to eliminate leftover clutter.
  - **Lock Inspector (`RmGetList`):** Shows exact running processes locking skipped files.
  - **Delete on Reboot (`MoveFileExW`):** Queues stubborn locked temp files for safe deletion on next restart.
  - **Non-destructive browser cleanup:** Touches only temporary cache folders — **never** cookies, passwords, logins, bookmarks, or history.
- **Drive `C:` Space Lens:** Visualizes the top-15 largest folders/files on Drive `C:`.

### 4. Dedicated System, Network & Developer Tools
- **Network & VPN Proxy Doctor:** Detects stuck Windows WinInet/WinHTTP proxies left behind after VPN disconnects + 1-click Reset Proxy, Flush DNS, Reset Winsock, and Reset TCP/IP.
- **Developer Cache Cleaner:** Safely cleans `npm`, `Cargo`, `NuGet`, `Gradle`, `pip`, and `VS Code` caches without touching source code or configs.
- **Disk Health (SMART) & Device Manager Audit:** Native Win32 `CfgMgr32` faulty-driver scanner (`Code 43`, `Code 10`, etc.) + physical disk health and temperature telemetry.
- **Startup Toggle Manager:** Lists Startup apps across Registry, Startup folders, and non-Microsoft Scheduled Tasks with reversible Enable/Disable toggles.
- **UX & Developer Debug Console:** 1-Click Safe Clean, persistent Ignore/Whitelist Manager, Backups & System Restore Points Manager, and a built-in **Developer Debug Console** with IPC tracing, timing profiler, skipped OS error codes, and PII-redacted **Copy AI Debug Bundle**.

---

## Safety & Transparency

- **100% Offline & Zero Telemetry:** No tracking, no analytics, no outbound network calls.
- **Backup-First Design:** Automatic `.reg` backups, `.evtx` archives, optional Windows System Restore Points, and Safe Trash to Recycle Bin.
- **Symlink/Junction Protection:** Never follows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) and hard-blocks critical OS and personal document directories.
- **Windows SmartScreen Notice:** Because open-source releases are not signed with a paid commercial EV Code Signing certificate, Windows Defender SmartScreen may show *"Windows protected your PC"* on first launch. Every official release binary is built transparently from this public source code via [GitHub Actions](./.github/workflows/release.yml) and published with `SHA256SUMS.txt` so you can verify file integrity or build directly from source.

> **Disclaimer:** System diagnostics and cleanup tools modify system caches, services, and registry entries when you explicitly confirm an action. Always review selected items and keep automatic backups / System Restore Points enabled.

---

## Installation

Download the latest release from the **Releases** page:
- **Installer:** `WinMedic_1.0.0_x64-setup.exe` (NSIS installer, ~1.6 MB)
- **Portable:** `WinMedic-portable-x64.exe` (standalone single executable, ~4.3 MB)

Verify checksum (PowerShell):
```powershell
Get-FileHash .\WinMedic_1.0.0_x64-setup.exe -Algorithm SHA256
```

---

## Building from Source (Windows 10/11 x64)

### Prerequisites
- [Node.js](https://nodejs.org/) 20+
- [Rust](https://rustup.rs/) (stable)
- Visual Studio 2022 C++ Build Tools (MSVC) **or** LLVM-MinGW (`stable-x86_64-pc-windows-gnullvm`)
- Microsoft Edge WebView2 Runtime (built into Windows 11)

### Commands
```powershell
# Install frontend dependencies
npm install

# Run in development mode
npm run tauri:dev

# Run frontend type-check & build
npm run build

# Run full Rust unit & acceptance test suite
cd src-tauri
cargo test

# Build release executable & NSIS installer
cd ..
npm run tauri:build
```

---

## Built with AI

**WinMedic** was designed, written, and debugged in collaboration with **Google AI** inside **Antigravity**. Every diagnostic check, safety guardrail, and fix was iteratively tested and verified against real Windows environments and automated unit/acceptance tests (`cargo test` + GitHub Actions CI).

If you find a bug, false positive, or edge case on your PC, open the **Developer Debug Console**, copy the sanitized **AI Debug Bundle**, and share it in a GitHub Issue.

---

## License

Licensed under the [MIT License](./LICENSE).

