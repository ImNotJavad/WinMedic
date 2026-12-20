# Changelog

All notable changes to **WinMedic** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/).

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
