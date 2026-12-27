## Summary
Briefly describe what this pull request changes and why.

## Checklist
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes with zero warnings
- [ ] `cargo test --workspace` and `.\scripts\test-ci-local.ps1` pass with zero failures
- [ ] Pure-Rust compliance preserved (zero Node.js, TypeScript, or `powershell.exe` invocations in `crates/*`)
- [ ] UI uses `var(--wm-*)` CSS tokens only and bilingual `Lang::t(en, fa)` strings (LTR + RTL)
- [ ] All safety guardrails and backup-first guarantees preserved
- [ ] No personal data, secrets, or generated build artifacts committed
