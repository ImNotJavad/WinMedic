# Contributing to WinMedic

Thank you for helping make **WinMedic** safer, faster, and more useful for Windows users!

## Development Prerequisites (Windows 10/11 x64)

- **Node.js** 20+ and **npm**
- **Rust** stable toolchain (`rustup`)
- Either **Visual Studio 2022 C++ Build Tools** (MSVC) **or** **LLVM-MinGW** with `stable-x86_64-pc-windows-gnullvm`
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 11 and modern Windows 10)

## Getting Started

```powershell
# 1. Install frontend dependencies
npm install

# 2. Launch Tauri development app (auto-detects MSVC or LLVM-MinGW)
npm run tauri:dev

# 3. Run frontend type-check & production bundle
npm run build

# 4. Run full Rust unit & acceptance test suite
cd src-tauri
cargo test
```

## Safety Rules for Pull Requests

Because WinMedic interacts with real Windows systems, **all PRs must preserve these safety invariants**:

1. **Never bypass path guardrails** (`is_safe_cleanup_path`, `is_allowed_temp_path`, `is_reparse_point`).
2. **Never delete Registry keys/values without `.reg` backup-first enforcement.**
3. **Never write destructive tests against live user directories or real HKLM/HKCU keys** — always use isolated temporary directories or dedicated temporary test subkeys that clean up on `Drop`.
4. **Keep UI strings bilingual:** Every user-facing label must be updated in both `src/i18n/en.ts` (LTR) and `src/i18n/fa.ts` (RTL).
5. **Run all tests before submitting:** Both `npm run build` and `cargo test` must pass with zero errors.

## Reporting Bugs with Debug Bundles

If you are reporting a bug on your Windows machine, open the **Developer Debug Console** tab inside WinMedic and click **Copy AI Debug Bundle (Markdown)**. It automatically strips personal usernames, hostnames, and secrets so you can paste it safely into a GitHub Issue.
