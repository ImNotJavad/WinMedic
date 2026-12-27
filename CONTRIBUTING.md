# Contributing to WinMedic

Thank you for helping make **WinMedic** (`ImNotJavad/WinMedic`) safer, faster, and more useful for Windows users!

## Development Prerequisites (Windows 10/11/Server x64 or ARM64)

- **Rust** stable toolchain (`rustup`, with bundled `rust-lld` configured in `.cargo/config.toml`)
- **Visual Studio 2022 C++ Build Tools** (MSVC) or native Windows ARM64 MSVC tools
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11 and modern Windows 10)
- **Zero Node.js / Zero TypeScript / Zero PowerShell in Rust crates** — WinMedic v2.3 is 100% Pure Rust using **Dioxus 0.7 Desktop**

Optional packaging tools (for building installers via `scripts/build-release.ps1`):
- **Inno Setup 6** (`JRSoftware.InnoSetup`)
- **WiX Toolset v4** (`dotnet tool install --global wix --version 4.0.6`)

## Getting Started

```powershell
# 1. Launch the Dioxus 0.7 desktop app (or pass --demo for read-only synthetic data)
cargo run -- --demo

# 2. Run Clippy with warnings denied
cargo clippy --workspace --all-targets -- -D warnings

# 3. Run full 4-crate Workspace unit, PAL, safety, SSR & design-token lint tests
cargo test --workspace

# 4. Run full local CI checks (Pure-Rust check, CSS tokens, URL slugs, CLI & SSR)
.\scripts\test-ci-local.ps1
```

## Safety & Architecture Rules for Pull Requests

Because WinMedic interacts with real Windows systems, **all PRs must preserve these invariants**:

1. **100% Pure Rust:** Never invoke `node`, `npx`, `tsc`, `powershell.exe`, or `pwsh` from any crate under `crates/*`.
2. **Never bypass path guardrails** (`crates/winmedic-engine/src/safety/guard.rs` and `crates/winmedic-platform/src/guard_paths.rs`: ancestor reparse-point checks, protected OS roots, fixed-drive checks).
3. **Never delete Registry keys/values without `.reg` backup-first enforcement.**
4. **Never write destructive tests against live user directories or real HKLM/HKCU keys** — always use isolated temporary directories or dedicated temporary test subkeys that clean up on `Drop`.
5. **Keep UI bilingual & token-driven:** Every user-facing label must use `Lang::t(en, fa)` for **English (LTR)** and **Persian/Farsi (RTL)**, and `assets/styles/app.css` must use `var(--wm-*)` CSS tokens only.
6. **Run local CI before submitting:** `.\scripts\test-ci-local.ps1` must pass with zero warnings or errors.

## Reporting Bugs with Debug Bundles

If you are reporting a bug on your Windows machine, open the **Settings & History / Debug Console** in WinMedic and click **Copy AI Debug Bundle (Markdown)**. It automatically strips personal usernames, hostnames, and secrets so you can paste it safely into a GitHub Issue on [ImNotJavad/WinMedic](https://github.com/ImNotJavad/WinMedic/issues).
