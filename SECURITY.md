# Security & Safety Policy

Because **WinMedic** inspects Windows system files, services, Event Logs, and Registry entries, safety and transparency are first-class engineering requirements.

## Core Safety Guarantees

1. **100% Local Operation & Zero Telemetry:** Scanning, disk indexing, backups, and system repair run strictly locally on your Windows machine (`%LOCALAPPDATA%\WinMedic\`) with zero analytics, tracking, or telemetry. Optional GitHub release checks (`https://api.github.com/repos/ImNotJavad/WinMedic/releases/latest`) respect the `auto_check_updates` setting (and `WINMEDIC_DISABLE_UPDATE_CHECK=1`), and OSV.dev checks are strictly opt-in.
2. **Read-Only by Default:** Running any diagnostic scan never modifies your system, files, services, or Registry.
3. **Explicit Confirmation & Backup-First Architecture:**
   - Every registry cleanup exports an automatic `.reg` backup before modifying or removing any key/value. If the backup fails, the deletion is aborted.
   - Service startup changes export a `.reg` backup of `HKLM\SYSTEM\CurrentControlSet\Services\<name>` prior to modification.
   - Event Log clearing exports `.evtx` backups first via `wevtutil epl` before calling `wevtutil cl`.
   - Suspicious orphaned software folders are moved safely to the **Windows Recycle Bin** instead of permanently deleted.
   - Users can automatically create a **Windows System Restore Point** before applying sensitive repairs.
4. **Strict Path & Registry Guardrails:**
   - Never follows symlinks, directory junctions, or reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`).
   - Hard-blocks cleanup inside critical OS paths (`C:\Windows\System32`, `SysWOW64`, `WinSxS`, `Program Files`, `Users\...\Documents`, etc.).
   - Excludes Microsoft System Components, MSI packages, drivers, and disconnected external/network drives (`GetDriveTypeW == DRIVE_FIXED`).
   - Browser cache cleanup touches only temporary cache folders and **never** accesses passwords, cookies, bookmarks, history, or login sessions.
5. **Least-Privilege UAC Elevation:** Launches as a standard user by default and requests Administrator elevation (`runas`) only when you explicitly click **Run as Administrator**.
6. **PII-Redacted Debug Bundles:** The **Copy AI Debug Bundle** feature redacts local usernames, user profile paths, hostnames, private IP addresses, and secret-like key/value pairs before copying or exporting.

## Reporting a Vulnerability

If you discover a security vulnerability or an unsafe cleanup edge case:

- **Do not** disclose exploitable details publicly before a fix is available.
- Use GitHub's **Private Vulnerability Reporting** (Security Advisories tab on `https://github.com/ImNotJavad/WinMedic`) or contact the maintainer privately via the email listed in Git commits.
- Please include:
  - Windows version & build
  - Exact reproduction steps
  - Any relevant sanitized output from WinMedic's **Developer Debug Console**

We aim to acknowledge reports promptly and release fixes transparently with full credit if desired.
