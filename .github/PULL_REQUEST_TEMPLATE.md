## Summary

<!-- Describe what this PR changes and why. Keep it concise and concrete. -->

- Related issue: Closes #

## Change Type

- [ ] Core Rust engine (`crates/atlas-core`)
- [ ] Safety red-lines / Whitelist / Security hardening
- [ ] Headless CLI / Agent Skill (`crates/atlas-cli`, `skills/`)
- [ ] Desktop UI / i18n (`apps/desktop-ui`, `crates/atlas-desktop`)
- [ ] Cleanup rule / AI storage / Zombie MCP rule
- [ ] Release pipeline, packaging, or documentation

## Verification & Safety Checklist

- [ ] `cargo test --workspace` passes locally on Windows (including red-line & safety-gate tests)
- [ ] If UI files changed: `pnpm --dir apps/desktop-ui exec tsc --noEmit` and `pnpm --dir apps/desktop-ui run build` pass with 0 errors
- [ ] No deletion path bypasses the unified Rust red-line + whitelist gate (`whitelist.rs` / `recycle.rs`) or defaults to permanent deletion
- [ ] No process termination path runs silently without explicit human confirmation and `PID + CreationTime` verification
- [ ] If UI copy changed: both `en-US` and `zh-CN` strings are updated with zero untranslated text leaked across locales
- [ ] Zero real usernames, personal filesystem paths, API keys, or unredacted logs appear in code, tests, or screenshots

## Real-Machine Test Evidence

<!-- Anti-AI-Slop check: briefly list the commands or scenarios you actually ran and verified on Windows. -->

- Windows version:
- Commands / scenarios verified:
