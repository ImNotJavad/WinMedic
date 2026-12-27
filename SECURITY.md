# Security & Safety Policy

Because **WinMedic** inspects Windows system files, running processes, services, Event Logs, and Registry entries, **safety, transparency, and zero-telemetry privacy** are non-negotiable engineering invariants.

---

## Supported Versions

| Version | Status | Security & Bug Fixes |
| :--- | :---: | :--- |
| **`2.3.x`** (Pure-Rust Dioxus 0.7) | ✅ Supported | Active security patches & releases |
| **`1.0.x`** (Legacy Tauri/React) | ❌ End of Life | Please upgrade to [`v2.3.0+`](https://github.com/ImNotJavad/WinMedic/releases/latest) |

---

## Privacy & Network Transparency Matrix

| Feature | Network Access | Data Sent | User Control |
| :--- | :---: | :--- | :--- |
| Storage Scan, SQLite Index, Treemap & Growth | ❌ **Offline (Zero)** | None — stays in `%LOCALAPPDATA%\WinMedic\` | Always 100% local |
| Safe Clean, Put Back, Registry, RAM & Repair | ❌ **Offline (Zero)** | None | Always 100% local |
| Local Crash & Debug Logs | ❌ **Offline (Zero)** | Never uploaded; saved only to `crash.log` | Local file only |
| GitHub Release Update Check | 🟡 Optional HTTPS | Read-only `GET` to `api.github.com/repos/ImNotJavad/WinMedic/releases/latest` (zero PC telemetry) | Toggle `auto_check_updates` in Settings or set `WINMEDIC_DISABLE_UPDATE_CHECK=1` |
| OSV.dev Package Vulnerability Audit | 🟡 Strict Opt-In | Only global `npm`/`Cargo`/`PyPI` package names & versions (never local paths, usernames, or hostnames) | Runs **only** on explicit user click |

---

## Defense-in-Depth Safety Guarantees

1. **Read-Only Scans by Default:** Running any diagnostic scan never mutates files, services, scheduled tasks, or Registry hives.
2. **Recycle Bin First + Reversible Put Back:** Cleanup Dock actions move files to the Windows Recycle Bin (`IFileOperation` + `FOFX_RECYCLEONDELETE`) and log every batch in `cleanup_ledger.json`. **Put Back** restores items directly from `$Recycle.Bin` with a strict **No-Overwrite** invariant if a newer file exists at the original path.
3. **Delete-Time TOCTOU Verification Gate (`guard.rs` & `guard_paths.rs`):**
   - Walks every ancestor folder up to drive root and blocks symlinks, directory junctions, and reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
   - Hard-blocks critical Windows roots across both **x64 and ARM64** (`C:\Windows`, `System32`, `SysWOW64`, `SysArm32`, `SyChpe32`, `WinSxS`, `Program Files`, `Program Files (Arm)`, `ProgramData`, `$Recycle.Bin`, `%USERPROFILE%` root folders).
   - Verifies fixed-drive status (`GetDriveTypeW == DRIVE_FIXED`) and excludes Microsoft System Components, MSI packages, and drivers.
   - Detects locked files via Windows Restart Manager (`RmGetList`) and requests graceful close via `WM_CLOSE` only — **never** `TerminateProcess`.
4. **Backup-First System Modifications:**
   - Registry cleanups and service changes export timestamped `.reg` backups before modification (if backup fails, deletion aborts).
   - Event Log clearing archives `.evtx` backups first via `wevtutil epl`.
   - Browser cache cleanup touches only temporary cache folders — **never** passwords, cookies, bookmarks, history, or login sessions.
   - External-drive file moves verify exact byte size + full **SHA-256** checksum before recycling the source.
5. **Hardened External Networking & Links:**
   - All HTTPS requests use Windows native **SChannel** (`TlsProvider::NativeTls` + `RootCerts::PlatformVerifier`) via `build_https_agent`.
   - External links (`open_external_url`) strictly validate `https://` scheme and reject control characters, quotes, whitespace, and non-HTTPS protocols (`http://`, `file://`, `javascript:`).
   - Release URLs returned by GitHub API are sanitized to the exact `https://github.com/ImNotJavad/WinMedic/` prefix.
6. **Least-Privilege UAC & PII Redaction:**
   - Launches as Standard User by default and isolates WebView2 user-data directories (`WebView2` vs `WebView2-admin`).
   - **Copy AI Debug Bundle** strips local usernames, profile paths, hostnames, private IPs, and secret-like key/value pairs before copying.

For deeper technical details, see [docs/SAFETY.md](docs/SAFETY.md).

---

## Reporting a Vulnerability

If you discover a security vulnerability, privilege-escalation bug, or unsafe cleanup edge case:

- **Do not** open a public issue with exploitable details before a fix is published.
- Submit a private report via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/ImNotJavad/WinMedic/security/advisories/new)** on `ImNotJavad/WinMedic`.
- Please include:
  - Windows version, edition, and architecture (`winmedic --capabilities --json`)
  - Exact reproduction steps
  - Any relevant sanitized output from WinMedic's **Developer Debug Console**

We aim to acknowledge reports within **48 hours** and publish coordinated fixes with full credit if desired.
