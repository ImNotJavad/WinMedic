<p align="center">
  <img src="docs/media/winmedic-hero-banner.png" alt="WinMedic v2.3 — 100% Pure Rust Windows Storage & Repair Suite" width="100%" />
</p>

<p align="center">
  <strong>100% Pure-Rust Windows 10, Windows 11 & Windows Server storage intelligence, safety-first cleaner, RAM optimizer & native system repair suite — compiled into a single ~7.8 MB binary with zero telemetry.</strong>
</p>

<p align="center">
  <a href="https://github.com/ImNotJavad/WinMedic/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ImNotJavad/WinMedic/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI" alt="CI Status" /></a>
  <a href="https://github.com/ImNotJavad/WinMedic/releases/latest"><img src="https://img.shields.io/github/v/release/ImNotJavad/WinMedic?style=flat-square&color=0EA5A4&logo=github&label=Release" alt="Latest Release" /></a>
  <a href="https://github.com/ImNotJavad/WinMedic/releases"><img src="https://img.shields.io/github/downloads/ImNotJavad/WinMedic/total?style=flat-square&color=2563EB&label=Downloads" alt="Total Downloads" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/100%25_Pure_Rust-Dioxus_0.7-DEA584?style=flat-square&logo=rust&logoColor=white" alt="100% Pure Rust" />
  <img src="https://img.shields.io/badge/Windows-10_%7C_11_%7C_Server-0078D6?style=flat-square&logo=windows11&logoColor=white" alt="Windows 10, 11, Server" />
  <img src="https://img.shields.io/badge/Arch-x64_%7C_ARM64-6366F1?style=flat-square" alt="x64 and ARM64" />
  <img src="https://img.shields.io/badge/Telemetry-Zero-10B981?style=flat-square" alt="Zero Telemetry" />
</p>

<p align="center">
  <a href="#-download--install"><strong>Download</strong></a> &nbsp;·&nbsp;
  <a href="#-visual-tour">Screenshots</a> &nbsp;·&nbsp;
  <a href="#-what-winmedic-does">Features</a> &nbsp;·&nbsp;
  <a href="#-4-level-safety-architecture">Safety</a> &nbsp;·&nbsp;
  <a href="#-architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#-build-from-source">Build</a> &nbsp;·&nbsp;
  <a href="#-headless-cli">CLI</a> &nbsp;·&nbsp;
  <a href="README.fa.md"><strong>🇮🇷 مستندات فارسی</strong></a>
</p>

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-en-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/dashboard-en-light.png" />
    <img alt="WinMedic v2.3 Overview — Warm Graphite Design System" src="docs/screenshots/dashboard-en-dark.png" width="100%" />
  </picture>
  <br />
  <sub><em>Automatically adapts to your GitHub Light or Dark theme — Warm Graphite palette, Okabe–Ito color-blind-safe storage bar, and live Windows capability detection.</em></sub>
</p>

---

## Why WinMedic?

Most Windows cleaners are either bloated Electron apps, closed-source telemetry collectors, or aggressive "registry boosters" that quietly break apps. **WinMedic v2.3** takes a different path:

- **100% Pure Rust, Single Native Binary (~7.8 MB):** Dioxus 0.7 Desktop UI, SQLite whole-disk index, native Win32/WMI diagnostics, safety engine, and headless CLI — **zero Node.js**, **zero TypeScript**, and **zero PowerShell** spawns.
- **Reversible by Default:** Every cleanup moves items to the Windows Recycle Bin with a local ledger and 1-click **Put Back** (strictly never overwriting newer files). Registry and service changes export `.reg` backups before touching anything.
- **Built for Developers, Power Users & Everyday PCs:** Finds 46 marker-verified project build artifacts, Ollama shared-blob models, WSL2 `ext4.vhdx` bloat, Docker caches, locked files, RAM-hungry background apps, and Windows system corruption.
- **Native Bilingual UX:** First-class **English (LTR)** and **Persian / فارسی (RTL)** with Warm Graphite Dark, Light, and High-Contrast themes.
- **Zero Telemetry & Optional Update Alerts:** Everything runs 100% locally. Built-in GitHub Release update alerts notify you when a new version drops on `ImNotJavad/WinMedic` (toggleable anytime in Settings).

---

## 📦 Download & Install

Grab the latest pre-built binaries from [**GitHub Releases (`v2.3.0`)**](https://github.com/ImNotJavad/WinMedic/releases/latest):

| Package | Architecture | Best For | Direct Download (`v2.3.0`) |
| :--- | :---: | :--- | :--- |
| **Inno Setup Installer (`.exe`)** | `x64` | Most Windows 10/11 users (Start Menu, optional context menu & startup) | [WinMedic-2.3.0-x64-inno-setup.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-x64-inno-setup.exe) |
| **Windows Installer (`.msi`)** | `x64` | Enterprise / IT / silent deployment (`msiexec /i`) | [WinMedic-2.3.0-x64.msi](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-x64.msi) |
| **Single-File Portable (`.exe`)** | `x64` | Zero-install USB / instant run anywhere (~7.8 MB) | [WinMedic-2.3.0-portable-x64.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-portable-x64.exe) |
| **Portable Archive (`.zip`)** | `x64` | Portable binary + offline docs & license | [WinMedic-2.3.0-x64-portable.zip](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-x64-portable.zip) |
| **Inno Setup Installer (`.exe`)** | `ARM64` | Snapdragon / Windows on ARM laptops | [WinMedic-2.3.0-arm64-inno-setup.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-arm64-inno-setup.exe) |
| **Single-File Portable (`.exe`)** | `ARM64` | Native ARM64 zero-install binary (~7.3 MB) | [WinMedic-2.3.0-portable-arm64.exe](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-portable-arm64.exe) |
| **Portable Archive (`.zip`)** | `ARM64` | Native ARM64 portable bundle | [WinMedic-2.3.0-arm64-portable.zip](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/WinMedic-2.3.0-arm64-portable.zip) |
| **Checksums (`SHA256SUMS.txt`)** | All | Cryptographic integrity verification | [SHA256SUMS.txt](https://github.com/ImNotJavad/WinMedic/releases/download/v2.3.0/SHA256SUMS.txt) |

> **System Requirements:** Windows 10 (1903+), Windows 11, or Windows Server 2019+ (`x64` or `ARM64`). Uses built-in Microsoft Edge WebView2 Runtime (with an automatic native prompt if absent on older Windows 10/Server builds).

<details>
<summary><strong>Verify SHA-256 checksum in PowerShell</strong></summary>

```powershell
Get-FileHash .\WinMedic-2.3.0-x64-inno-setup.exe -Algorithm SHA256
# Compare output with the corresponding line in SHA256SUMS.txt
```

</details>

---

## 🖼️ Visual Tour

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/dev-ai-tools.png" alt="Dev & AI Tools Cleaner" />
      <p align="center"><strong>Dev & AI Storage</strong> — 46 project artifacts, Ollama blobs, Docker & WSL2 VHDX</p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/ram-optimizer.png" alt="RAM & Services Optimizer" />
      <p align="center"><strong>RAM & Services Optimizer</strong> — Live memory breakdown, profiles & safe trims</p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/windows-health.png" alt="Windows Health & Repair Hub" />
      <p align="center"><strong>Windows Health & Repair</strong> — SFC, DISM, Registry, Network, SMART & Event Logs</p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/dashboard-fa-dark.png" alt="Native Persian RTL Interface" />
      <p align="center"><strong>Native Persian (RTL)</strong> — Complete bilingual UX with right-to-left layout</p>
    </td>
  </tr>
</table>

<details>
<summary><strong>More screenshots (Light Mode & Settings / Auto-Updates)</strong></summary>

<table>
  <tr>
    <td width="50%">
      <img src="docs/screenshots/dashboard-en-light.png" alt="Calm Light Mode" />
      <p align="center"><strong>Calm Light Theme</strong> — High legibility with zero glare</p>
    </td>
    <td width="50%">
      <img src="docs/screenshots/settings-updates.png" alt="Settings, Automation & Updates" />
      <p align="center"><strong>Settings & Automation</strong> — Tray, scheduler, hibernation & GitHub update alerts</p>
    </td>
  </tr>
</table>

</details>

---

## ✨ What WinMedic Does

| Area | Capabilities |
| :--- | :--- |
| **Storage Intelligence** | Multi-drive SQLite disk index (`disk_index.sqlite`) with offline volume memory, instant search, **Squarified Treemap** (Ballast 5-band depth), Okabe–Ito category bar, daily folder growth tracker (`growth.sqlite`), and CSV/JSON export. |
| **Developer & AI Cleaners** | **46 marker-verified** project artifacts (`node_modules`, Cargo `target`, `.venv`, `bin`/`obj`, `.gitignore`-aware `dist`/`build`), 18+ toolchain caches, AI coding agent caches, Ollama SHA-256 shared-blob refcounting, Git Worktree health, safe Docker prune (volumes preserved), and native Win32 `VirtDisk` WSL2 `ext4.vhdx` compaction. |
| **Large Files, Apps & Locks** | 3-stage SHA-256 Duplicate Finder + Smart Keeper, SHA-256 verified Move-to-External-Drive, native Win32 OneDrive cloud offload, Steam game library breakdown, Deep App Uninstaller with **Shared-File Protection**, and **File Locksmith** (`RmGetList`). |
| **RAM & Windows Toolkit** | Real-time RAM & working-set optimizer with Auto RAM Guard profiles, safe service/startup audit, capability-aware Windows 10/11/Server Debloat & Privacy presets, Context Menu manager, and Hibernation (`hiberfil.sys`) control. |
| **Core Windows Health** | Live-streaming `sfc /scannow` & `DISM /RestoreHealth`, Event Log root-cause analyzer (`wevtapi`), Registry Cleaner with mandatory `.reg` backups, Network & Proxy Doctor, native Rust WMI SMART + `CfgMgr32` Device Manager health, System Restore Points (`SRSetRestorePointW`), and opt-in OSV.dev audit. |
| **Automation & Updates** | Native Windows Task Scheduler auto-clean & low-space alerts (zero persistent daemon), System Tray companion (`--minimized`), Explorer right-click `--inspect`, PII-redacted AI Debug Bundle, and automatic GitHub Release update alerts. |

---

## 🛡️ 4-Level Safety Architecture

WinMedic is engineered to **never break Windows or silently lose user data** (full specification in [docs/SAFETY.md](docs/SAFETY.md) & [SECURITY.md](SECURITY.md)):

| Verdict | Meaning | Enforcement |
| :--- | :--- | :--- |
| 🟢 **`Safe`** | Verified regenerable cache or marker-confirmed build artifact | Moves to Recycle Bin via COM `IFileOperation` with 1-click **Put Back** |
| 🟡 **`Quit First`** | Target is locked by an active application (`RmGetList`) | Requests polite close via `WM_CLOSE` only — **never** `TerminateProcess` |
| 🟠 **`Check`** | Needs user confirmation (e.g., recent project, missing lockfile, leftover) | Surfaced with 29 bilingual *"What is this?"* knowledge explanations |
| 🔴 **`Protected`** | Critical OS root (`System32`, `SysArm32`, `WinSxS`), symlink/junction, or shared app data | Permanently blocked at delete-time TOCTOU gate (`guard.rs` + `guard_paths.rs`) |

---

## 🧱 Architecture

WinMedic is structured as a modular **4-crate Pure-Rust Cargo Workspace** with a dedicated Platform Abstraction Layer (`PAL`):

```mermaid
flowchart LR
    APP["winmedic-app<br/>(Dioxus 0.7 Desktop UI · Tray · SSR)"] --> ENG["winmedic-engine<br/>(Scanners · SQLite Index · Safety · CLI)"]
    ENG --> PAL["winmedic-platform<br/>(Win32 PAL · SafeFs · WebView2 · ARM64 Guards)"]
    ENG --> CORE["winmedic-core<br/>(Models · Capabilities · Safety Verdicts)"]
    PAL --> CORE
    APP --> PAL
    APP --> CORE
```

- **`winmedic-engine`** has **zero UI/Dioxus/WebView2 dependencies**, enabling sub-10-second headless test cycles (`cargo t-engine`) and fast CLI execution.
- **Native Windows SChannel TLS** (`ureq` + `TlsProvider::NativeTls` + `RootCerts::PlatformVerifier`) keeps binaries compact and respects system certificates on both `x64` and `ARM64`.

---

## 🛠️ Build From Source

Requires **Rust stable** + **Visual Studio 2022 C++ Build Tools** (`.cargo/config.toml` automatically enables Rust's bundled `rust-lld` fast linker):

```powershell
# Launch desktop app in safe read-only Demo Mode
cargo run -- --demo

# Run all 161 Workspace tests (or headless engine tests only)
cargo test --workspace
cargo t-engine

# Fast local builds & full release builds
cargo b-fast            # release-fast (incremental, ~5s warm edit)
cargo build --release   # release (parallel ThinLTO)
cargo b-dist            # dist (Fat LTO, smallest ~7.8 MB EXE)

# Verify ARM64 cross-target & run full 8-stage local CI suite
cargo check-arm64
.\scripts\test-ci-local.ps1

# Build Portable EXE/ZIP + Inno Setup EXE + WiX v4 MSI + SHA256SUMS
.\scripts\build-release.ps1 -Version 2.3.0 -Profile release -Arch x64
```

---

## 💻 Headless CLI

Every diagnostic and automation engine works directly from the command line with machine-readable JSON output:

```powershell
winmedic --version --json                     # App name & version
winmedic --capabilities --json                # Windows edition, arch & WebView2
winmedic --check-space --threshold-gb 15 --json
winmedic --index --drive C:\ --json           # Refresh SQLite whole-disk index
winmedic --scan --json                        # Full read-only diagnostic report
winmedic --auto-clean --dry-run --json        # Preview scheduled auto-clean rules
winmedic --who-locks C:\path\to\file --json   # Native Restart Manager lock lookup
```

---

## 🗺️ Roadmap

- ✅ **`v2.3.0`** — 100% Pure-Rust 4-crate workspace, Dioxus 0.7 Warm Graphite UI, Windows 10/11/Server + ARM64 builds, Inno Setup + WiX MSI installers, and in-app GitHub Release update alerts.
- 🔜 **`v2.4.0`** — Official WinGet & Scoop package submissions, native ARM64 MSI installer, smart storage trend alerts, and expanded localization.
- 🔭 **Future** — Leveraged `winmedic-core` / `winmedic-platform` PAL toward cross-platform diagnostics.

---

## 🤝 Contributing & License

- Contributions, bug reports, and translations are welcome! Read [**CONTRIBUTING.md**](CONTRIBUTING.md) and [**SECURITY.md**](SECURITY.md) before opening a PR.
- Released under the [**MIT License**](LICENSE) (`Copyright © 2026 MoHammad Javad`) — free to use, modify, and distribute for personal and commercial purposes with attribution and without warranty.
