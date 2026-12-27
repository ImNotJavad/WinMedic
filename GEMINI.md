---
description: Core engineering guardrails and invariants for the WinMedic 100% Pure-Rust Windows workspace.
---

# WinMedic Workspace Rules

## Architecture & Pure-Rust Invariants
- **100% Pure Rust**: Never introduce Node.js, TypeScript, npm, or spawn `powershell.exe`/`pwsh` from any crate under `crates/*`.
- **Design System & Bilingual UI**: Use strictly `var(--wm-*)` tokens in `assets/styles/app.css` (zero raw hex/rgb/hsl) and wrap every user-facing string in `Lang::t(en, fa)` for English (LTR) and Persian (RTL).
- **Safety-First Deletion**: Never bypass `guard.rs` / `guard_paths.rs` TOCTOU & protected-path checks (including ARM64 `SysArm32`/`SyChpe32`), always export `.reg` backups before Registry deletion, and never call `TerminateProcess` for graceful app quit (`WM_CLOSE` only).
- **Test Isolation**: Unit and integration tests must run strictly inside ephemeral `std::env::temp_dir()` sandboxes and never mutate real user files or live Registry hives.

## Networking (`ureq 3.x`) Invariant
- `Cargo.toml` configures `ureq` with `default-features = false, features = ["native-tls", "json", "gzip"]`. Because `ureq 3.x` always defaults `TlsProvider` to `Rustls`, **never** construct a bare `ureq::Agent::config_builder().build()` for HTTPS.
- Always construct HTTPS clients via `winmedic_engine::utils::update_check::build_https_agent(timeout)` (which explicitly sets `TlsProvider::NativeTls` + `RootCerts::PlatformVerifier` for Windows SChannel).

## Windows PowerShell 5.1 Shell Discipline
- Avoid `&&`/`||`; chain with `;` and check `$LASTEXITCODE`.
- Use `$ErrorActionPreference = "Continue"` around native `cargo`/`git` commands so stderr progress output does not terminate scripts prematurely.
- When calling `gh.cmd` with JSON output on Windows, parse with PowerShell `ConvertFrom-Json` instead of passing double-quoted `--jq` filters through `.cmd`.
