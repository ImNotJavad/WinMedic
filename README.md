# WinMedic v2.3 — 100% Pure Rust Windows Storage Intelligence, Safety-First Cleanup & Core Diagnostics

[![CI](https://github.com/ImNotJavad/WinMedic/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **100% Unified Pure Rust** — Desktop UI ([Dioxus 0.7 Desktop](https://dioxuslabs.com/)), SQLite Whole-Disk Index, Native Win32/WMI Telemetry, Safety Engine, Headless CLI, and CI Design-Token Linter all compiled into a **single native Windows `.exe`** with **zero Node.js**, **zero TypeScript**, and **zero PowerShell** calls!

**Repository & Releases:** [github.com/ImNotJavad/WinMedic](https://github.com/ImNotJavad/WinMedic) • **Persian documentation:** [README.fa.md](README.fa.md) • **Safety architecture:** [docs/SAFETY.md](docs/SAFETY.md)

---

## Highlights

- **Warm Graphite Design System (Purge + Ballast Benchmark):** Calm Light, Dark & High-Contrast palettes, color-blind-safe Okabe–Ito disk breakdown bar, Ballast 5 inverted depth bands for Squarified Treemap, and full bilingual **English (LTR)** + **Persian / فارسی (RTL)**.
- **4-Level Safety Engine & Instant Put Back:**
  - Shape-first verdicts (`Safe`, `Quit First`, `Check`, `Protected`) + 29 bilingual "What is this?" knowledge entries.
  - Delete-time TOCTOU gate (ancestor symlink/junction walk, Restart Manager `RmGetList`, Git lock/rebase/dirty/stash protection, graceful `WM_CLOSE` quit — never `TerminateProcess`).
  - Reversible Windows `$Recycle.Bin` `$I`/`$R` **Put Back** with strict no-overwrite conflict protection.
- **SQLite Whole-Disk Index & Growth Tracker:** Multi-drive `disk_index.sqlite` (with offline/disconnected volume memory), instant search, Squarified Treemap, Everything Else 4-bucket guide, CSV/JSON export, and non-double-counting daily folder growth (`growth.sqlite`).
- **Developer, AI & Storage Deep Scanners:** 46 marker-verified project build artifacts (`.gitignore` & Python lockfile rules), 18+ toolchain caches, AI coding agent caches, Ollama SHA-256 shared-blob reference counting, Git Worktree health + PR state, Docker prune (volumes preserved), native Win32 `VirtDisk` WSL2 `ext4.vhdx` compaction, SHA-256 verified file moves, native Win32 OneDrive offload, 3-stage SHA-256 duplicates + Smart Keeper, and Deep App Uninstaller with Shared-File Protection.
- **Native Windows Health & Repair:** `sfc /scannow`, `DISM /RestoreHealth`, Registry Cleaner with automatic `.reg` backups, Network & Proxy Doctor, Native Rust WMI SMART disk health + Win32 `CfgMgr32` Device Manager errors, Startup Toggle Manager, Offline Security Posture + opt-in Pure-Rust `ureq` OSV.dev audit, Live System Monitor, Native Win32 `SRSetRestorePointW` Restore Points, and configurable GitHub Release update alerts (`ImNotJavad/WinMedic`, zero telemetry).

---

## Build & Run (Pure Rust — 4-Crate Workspace & Fast Multi-Profile Toolchain)

WinMedic is organized as a **4-crate Cargo Workspace** (`winmedic-core`, `winmedic-platform` PAL, `winmedic-engine`, `winmedic-app`) supporting **Windows 10 (1903+), Windows 11, Windows Server (x64 & ARM64)** with Rust's bundled `rust-lld` fast linker (`.cargo/config.toml`):

```powershell
# Run all Workspace unit, PAL, safety, SSR, and design-token lint tests
cargo test --workspace  # or: cargo t-all

# Run headless backend tests ONLY (skips Dioxus/WebView2 completely!)
cargo t-engine

# Verify Windows ARM64 compilation (Core + Win32 PAL works on any x64 host; full workspace with MSVC ARM64 tools)
cargo check-arm64
cargo check-arm64-all

# Launch the native desktop app in fast dev mode (line-tables-only, no dep PDB bloat)
cargo run

# Ultra-fast local optimized build (opt-level=2, incremental, no LTO wait)
cargo b-fast            # or: cargo build --profile release-fast
cargo r-fast            # or: cargo run --profile release-fast

# Standard Release (parallel ThinLTO across all CPU cores, stripped single EXE)
cargo build --release   # or: cargo b-rel

# Maximum-shrink Distribution Release (Fat LTO + single CGU for final GitHub tags)
cargo b-dist            # or: cargo build --profile dist

# Run local CI verification (Pure-Rust, CSS token, URL slug, clippy, tests, CLI & SSR)
.\scripts\test-ci-local.ps1

# Package Portable EXE, Portable ZIP, Inno Setup EXE, WiX v4 MSI & SHA256SUMS:
.\scripts\build-release.ps1 -Profile release-fast -Arch x64 -SkipTests
.\scripts\build-release.ps1 -Version 2.3.0 -Profile release -Arch x64
.\scripts\build-release.ps1 -Version 2.3.0 -Profile dist -Arch arm64
```

### Headless CLI

```powershell
winmedic --version
winmedic --capabilities --json
winmedic --check-space --threshold-gb 15 --json
winmedic --index --drive C:\ --json
winmedic --auto-clean --dry-run --json
winmedic --scan --json
winmedic --who-locks <path> --json
```
