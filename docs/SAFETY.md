# WinMedic v2.3 — Safety Architecture & Privacy Guarantees

WinMedic v2.3 is built around one non-negotiable engineering principle inspired by **Purge** and **Ballast**: **never break a user's system or silently delete irrecoverable data.**

## 1. Recycle Bin by Default + Put Back Ledger
- All user-initiated cleanups from the **Cleanup Dock** (App Caches, Project Build Artifacts, Large Files, Duplicates, Orphaned Leftovers, Uninstaller AppData leftovers, Disk Explorer, and Auto-Clean rules) move items to the **Windows Recycle Bin** via COM `IFileOperation` with `FOFX_RECYCLEONDELETE`.
- WinMedic **never automatically empties** the Recycle Bin.
- Every Trash batch is persisted in `%LOCALAPPDATA%\WinMedic\cleanup_ledger.json`. Clicking **Put Back** parses native Windows `$Recycle.Bin` `$I`/`$R` records and restores items atomically.
- **No-Overwrite Invariant:** Before restoring any path via `Put Back`, WinMedic checks whether a new file or folder already exists at the original location. If so, that item is skipped with a clear conflict notice and **never overwritten**.

## 2. Delete-Time TOCTOU Re-Verification Gate (`crates/winmedic-engine/src/safety/guard.rs`)
Between scanning and clicking Clean Up, files can be locked, modified, or replaced by a symlink. Immediately before every deletion or move to Recycle Bin, WinMedic re-verifies:
1. **Ancestor Reparse-Point Walk:** Walks every parent directory up to the drive root to guarantee zero symlinks or NTFS junctions exist anywhere in the ancestry chain.
2. **Hard Protected Roots:** Permanently blocks drive roots (`C:\`), `C:\Windows`, `System32`, `SysWOW64`, `WinSxS`, `C:\Windows\Installer`, `Program Files`, `ProgramData`, `System Volume Information`, `$Recycle.Bin`, `hiberfil.sys`, `pagefile.sys`, `%USERPROFILE%`, and top-level personal folder roots (`Documents`, `Desktop`, `Downloads`, `Pictures`, `Videos`, `Music`).
3. **Ignore List Enforcement:** Re-checks user Ignore Rules at delete time.
4. **Open File Lock Detection (`RmGetList` + ToolHelp32):** Queries Windows Restart Manager and walks the Win32 process tree to identify the owning desktop application. Locked items are skipped cleanly and surfaced as `QuitFirst`.
5. **Graceful Quit Only (`WM_CLOSE`):** WinMedic sends polite `WM_CLOSE` messages to visible top-level windows and waits up to 4 seconds; it **never** calls `TerminateProcess` (force kill).

## 3. Marker-Verified Developer & AI Cleaners
- **Project Build Artifacts (`project_artifacts.rs`):** Folders are never matched by name alone:
  - `node_modules` requires sibling `package.json`
  - `target/` requires `Cargo.toml`, `pom.xml`, or `build.sbt`
  - `bin/` & `obj/` require `*.csproj`, `*.fsproj`, or `*.vbproj`
  - `dist/`, `build/`, `out/` are **only** eligible when explicitly ignored in `.gitignore`
  - `.venv`/`venv` require inner `pyvenv.cfg`, and downgrade to `CheckFirst` when no lockfile (`uv.lock`, `poetry.lock`, `requirements.txt`, `pyproject.toml`) is present
  - Active projects modified within 24 hours are protected/flagged `CheckFirst`
- **Ollama Local Models (`ai_storage.rs`):** Parses JSON manifests and reference-counts `sha256` blobs across all installed models so shared layers are never double-counted or damaged.
- **Docker & WSL2:** Docker cleanup never prunes Volumes; WSL2 VHDX compaction requires Administrator elevation and cleanly shuts down WSL first.

## 4. Shared-File Protection in App Uninstaller (`app_uninstaller.rs`)
- Before removing any related AppData/ProgramData path during uninstall, WinMedic cross-checks every other installed application. Paths shared by 2+ apps (e.g., `ProgramData\Adobe`) are automatically marked `Protected` and excluded from removal.
- Every registry modification or uninstall exports a timestamped `.reg` backup first.

## 5. Byte-for-Byte Verified Move & Duplicates
- **Duplicates (`duplicates.rs`):** 3-stage pipeline (exact size → first/last 64 KB hash → full SHA-256) with Smart Keeper preservation so one clean copy is always protected.
- **Move to External Drive (`large_files.rs`):** Copies file → verifies exact byte count AND full SHA-256 checksum match → moves source to Recycle Bin **only** after a 100% match.

## 6. Privacy & Network Policy
- **100% Local Processing & Zero Telemetry:** Scanning, indexing (`disk_index.sqlite`, `growth.sqlite`), cleaning, backups, security posture checks, and `Year Recap` (aggregate totals only — zero filenames or app names) run strictly locally on your PC with zero analytics or telemetry.
- **Configurable GitHub Release Checks (`auto_check_updates`):** WinMedic checks `https://api.github.com/repos/ImNotJavad/WinMedic/releases/latest` (read-only public release metadata) to notify you when a new version is published. You can disable this anytime in **Settings** (`auto_check_updates = false`) or via `WINMEDIC_DISABLE_UPDATE_CHECK=1`.
- **Opt-In OSV.dev Audit:** Only runs when the user explicitly clicks **Check OSV.dev**, transmitting solely global package names and version numbers (never local paths, usernames, or hostnames).

## 7. Automated Safety Verification
Every security invariant above is enforced by isolated Rust workspace tests (`cargo test --workspace`) running strictly inside ephemeral `std::env::temp_dir()` sandboxes without mutating real user files or registry hives.
