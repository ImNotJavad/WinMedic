# WinMedic v2 — 100% Pure Rust Windows Storage Intelligence, Safety-First Cleanup & Core Diagnostics

[![CI](https://github.com/javad/WinCleener/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **100% Unified Pure Rust** — Desktop UI ([Dioxus 0.7 Desktop](https://dioxuslabs.com/)), SQLite Whole-Disk Index, Native Win32/WMI Telemetry, Safety Engine, Headless CLI, and CI Design-Token Linter all compiled into a **single native Windows `.exe`** with **zero Node.js**, **zero TypeScript**, and **zero PowerShell** calls!

**Persian documentation:** [README.fa.md](README.fa.md) • **Safety architecture:** [docs/SAFETY.md](docs/SAFETY.md)

---

## Highlights

- **Warm Graphite Design System (Purge + Ballast Benchmark):** Calm Light, Dark & High-Contrast palettes, color-blind-safe Okabe–Ito disk breakdown bar, Ballast 5 inverted depth bands for Squarified Treemap, and full bilingual **English (LTR)** + **Persian / فارسی (RTL)**.
- **4-Level Safety Engine & Instant Put Back:**
  - Shape-first verdicts (`Safe`, `Quit First`, `Check`, `Protected`) + 29 bilingual "What is this?" knowledge entries.
  - Delete-time TOCTOU gate (ancestor symlink/junction walk, Restart Manager `RmGetList`, Git lock/rebase/dirty/stash protection, graceful `WM_CLOSE` quit — never `TerminateProcess`).
  - Reversible Windows `$Recycle.Bin` `$I`/`$R` **Put Back** with strict no-overwrite conflict protection.
- **SQLite Whole-Disk Index & Growth Tracker:** Multi-drive `disk_index.sqlite` (with offline/disconnected volume memory), instant search, Squarified Treemap, Everything Else 4-bucket guide, CSV/JSON export, and non-double-counting daily folder growth (`growth.sqlite`).
- **Developer, AI & Storage Deep Scanners:** 46 marker-verified project build artifacts (`.gitignore` & Python lockfile rules), 18+ toolchain caches, AI coding agent caches, Ollama SHA-256 shared-blob reference counting, Git Worktree health + PR state, Docker prune (volumes preserved), native Win32 `VirtDisk` WSL2 `ext4.vhdx` compaction, SHA-256 verified file moves, native Win32 OneDrive offload, 3-stage SHA-256 duplicates + Smart Keeper, and Deep App Uninstaller with Shared-File Protection.
- **Native Windows Health & Repair:** `sfc /scannow`, `DISM /RestoreHealth`, Registry Cleaner with automatic `.reg` backups, Network & Proxy Doctor, Native Rust WMI SMART disk health + Win32 `CfgMgr32` Device Manager errors, Startup Toggle Manager, Offline Security Posture + opt-in Pure-Rust `ureq` OSV.dev audit, Live System Monitor, and Native Win32 `SRSetRestorePointW` Restore Points.

---

## Build & Run (Pure Rust — Single Toolchain)

```powershell
# Run all unit, safety, SSR, and Pure-Rust design-token lint tests
cargo test

# Launch the native desktop app
cargo run

# Build optimized single-binary release
cargo build --release
```

### Headless CLI

```powershell
winmedic --check-space --threshold-gb 15 --json
winmedic --index --drive C:\ --json
winmedic --auto-clean --dry-run --json
winmedic --scan --json
```
