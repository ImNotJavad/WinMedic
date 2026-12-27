# Contributing to WinMedic

<p align="center">
  <strong>Help make WinMedic faster, safer, and even more useful for Windows 10, Windows 11 & Windows Server users.</strong>
</p>

<p align="center">
  <a href="https://github.com/ImNotJavad/WinMedic/issues"><img src="https://img.shields.io/github/issues/ImNotJavad/WinMedic?style=flat-square&color=0EA5A4" alt="Open Issues"></a>
  <a href="https://github.com/ImNotJavad/WinMedic/pulls"><img src="https://img.shields.io/github/issues-pr/ImNotJavad/WinMedic?style=flat-square&color=0EA5A4" alt="Open PRs"></a>
  <a href="docs/SAFETY.md"><img src="https://img.shields.io/badge/Architecture-Safety--First-22C55E?style=flat-square" alt="Safety-First"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="MIT License"></a>
</p>

---

## 1. Prerequisites (Windows x64 or ARM64)

- **Rust stable** (`rustup` — `.cargo/config.toml` automatically uses Rust's bundled `rust-lld` fast linker)
- **Visual Studio 2022 C++ Build Tools** (MSVC x64 or native ARM64)
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11 and modern Windows 10)
- **Zero Node.js / Zero TypeScript / Zero PowerShell in Rust crates** — WinMedic v2.3+ is **100% Pure Rust** with **Dioxus 0.7 Desktop**

*Optional packaging toolchains (used by `scripts/build-release.ps1`):*
- **Inno Setup 6**: `winget install --id JRSoftware.InnoSetup -e`
- **WiX Toolset v4**: `dotnet tool install --global wix --version 4.0.6`

---

## 2. 4-Crate Workspace Architecture Map

| Crate | Path | Responsibility | Dependency Rules |
| :--- | :--- | :--- | :--- |
| **`winmedic-core`** | `crates/winmedic-core` | Shared models, OS/Arch capabilities, 4-level safety verdicts, 29-entry bilingual knowledge base | Zero Win32, zero UI, cross-platform pure Rust |
| **`winmedic-platform`** | `crates/winmedic-platform` | Windows PAL (WebView2 preflight, `SafeFs`, elevation, crash log, single-instance mutex, ARM64 + x64 protected paths) | Win32 APIs isolated behind PAL traits |
| **`winmedic-engine`** | `crates/winmedic-engine` | All scanners, SQLite disk index (`disk_index.sqlite` / `growth.sqlite`), TOCTOU safety gate, backups, CLI, GitHub updater | **Zero Dioxus/WebView2/GUI deps** (fast headless testing) |
| **`winmedic-app`** | `crates/winmedic-app` | Dioxus 0.7 Desktop UI (Warm Graphite EN LTR + FA RTL), System Tray, SSR preview generator, design-token lint tests | Entry binary `winmedic.exe` |

---

## 3. Fast Inner-Loop Development Cheatsheet

| Task | Command | Notes |
| :--- | :--- | :--- |
| Launch desktop app (read-only demo) | `cargo run -- --demo` | Synthetic data — touches nothing on your PC |
| Run backend tests only (~9s) | `cargo t-engine` | Skips compiling Dioxus & WebView2 completely |
| Fast local optimized build (~5s inc.) | `cargo b-fast` | `release-fast` profile (`opt-level=2`, no LTO wait) |
| Check ARM64 cross-compilation | `cargo check-arm64` | Validates `winmedic-core` + `winmedic-platform` on x64 hosts |
| Lint workspace (`-D warnings`) | `cargo clippy --workspace --all-targets -- -D warnings` | Required zero warnings |
| Full local CI verification (8 stages) | `.\scripts\test-ci-local.ps1` | Must pass before opening any PR |

---

## 4. Non-Negotiable Safety & Architecture Rules

Because WinMedic operates on real Windows systems, **every pull request must preserve these invariants**:

1. **100% Pure Rust:** Never invoke `node`, `npx`, `tsc`, `powershell.exe`, or `pwsh` from any crate under `crates/*`.
2. **Never Bypass Path Guardrails:** Preserve all ancestor reparse-point checks, ARM64/x64 protected OS roots, and fixed-drive checks in `crates/winmedic-engine/src/safety/guard.rs` and `crates/winmedic-platform/src/guard_paths.rs`.
3. **Backup-First Registry & Service Edits:** Never delete Registry keys/values or alter Windows services without first exporting a `.reg` backup (abort if backup fails).
4. **Windows Native TLS for HTTPS (`ureq 3.x`):** Always build HTTPS agents via `winmedic_engine::utils::update_check::build_https_agent(timeout)` (`TlsProvider::NativeTls` + `RootCerts::PlatformVerifier`). Bare `ureq::Agent::config_builder().build()` panics at runtime because `ureq 3.x` defaults to `Rustls`.
5. **Bilingual & Token-Driven UI:** Wrap every user-facing string in `Lang::t(en, fa)` for **English (LTR)** and **Persian / فارسی (RTL)**, and use strictly `var(--wm-*)` CSS tokens in `assets/styles/app.css` (zero raw hex/rgb/hsl literals).
6. **Isolated Sandbox Tests Only:** All unit and integration tests must run inside ephemeral `std::env::temp_dir()` folders (cleaned up on `Drop`) and never mutate real user profiles or live Registry hives.

---

## 5. Pull Request Checklist

Before submitting a PR:
- [ ] `.\scripts\test-ci-local.ps1` passes all 8 checks with exit code `0`.
- [ ] New UI elements render cleanly in **Dark**, **Light**, and **Persian (RTL)** modes (`winmedic --render-preview <dir>`).
- [ ] Any release-facing or startup networking change was verified with a **real non-demo launch** (`%LOCALAPPDATA%\WinMedic\crash.log` unchanged).
- [ ] Documentation (`README.md`, `README.fa.md`, `CHANGELOG.md`, `docs/SAFETY.md`) is updated if user-facing behavior changed.

---

## 6. Reporting Bugs Safely

When opening a bug report on [GitHub Issues](https://github.com/ImNotJavad/WinMedic/issues):
1. Open **Settings & History → Developer Debug Console** inside WinMedic.
2. Click **Copy AI Debug Bundle (Markdown)** — it automatically redacts your Windows username, profile paths, hostname, private IPs, and secret-like tokens.
3. Paste the sanitized bundle into your issue along with your Windows version & build (`winmedic --capabilities --json`).
