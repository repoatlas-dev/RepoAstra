---
name: project-atlas
description: Discover, audit, triage, clean, analyze disk space, monitor dev ports, manage installed apps/startup items, and safely export AI-touched and local Git projects using the headless `atlas` CLI (`--json`, dry-run by default).
---

# Project Atlas CLI Workflow

Use this skill whenever the user wants to:
- Discover local projects across Antigravity (`agy`), Codex, Claude Code, VS Code / Cursor / Windsurf recent workspaces, and auto-discovered developer roots; inspect Git & 3-state branch health; triage projects; or run verified non-destructive exports.
- Run **Mole-parity safe local maintenance** on Windows (AI Cleanup & Care, global dev caches, system junk, residual installers, disk space analysis, live system/port telemetry, installed app leftover audits, safe maintenance tasks, and Whitelist management) — **strictly read-only / dry-run by default** unless `--apply` or `--run` is explicitly passed.

## Core Safety Guarantees
- **Dry-run by default**: `atlas clean`, `atlas analyze`, `atlas status`, `atlas apps`, `atlas optimize`, and `atlas whitelist list` NEVER delete or mutate files on disk unless explicit opt-in flags (`--apply`, `--run`) are provided.
- **Hardcoded red-line protection + user Whitelist**: `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `.claude/settings.json`, `.codex/config.toml`, `.gemini/config`, `AGENTS.md`, `SKILL.md`, AI memories/skills, OS roots, current running binary, and all user-whitelisted paths are enforced in Rust core and cannot be deleted.
- **Zero-overwrite verified exports**: Every export (`export-digest`, `export-zip`, `export-bundle`) stages atomically outside source trees with Win32 no-replace publish.
- **Strict stdout JSON & Exit Codes**: Always pass `--json` when parsing output programmatically; logs go strictly to `stderr`.
  - `0`: success
  - `1`: runtime / validation / execution failure
  - `2`: CLI argument / usage parse error
  - `3`: optimistic CAS revision conflict on `triage`

## Standard Commands

### 1. Local Maintenance & Disk Care (Dry-Run First)
```powershell
# Preview AI Care, global dev caches, system junk, and residual installers (strictly read-only!)
atlas --json clean
atlas --json clean --category ai_care

# Only after user confirms, move safe default-checked items to Windows Recycle Bin:
atlas --json clean --apply

# Disk space analysis (Zero-UAC parallel NtQueryDirectoryFileEx)
atlas --json analyze "C:\Users\<You>\Documents"

# Real-time CPU, RAM, drives, top memory processes, and listening dev ports
atlas --json status

# Installed apps and safe leftover directory audit
atlas --json apps --search "cursor"
atlas --json apps --search "cursor" --leftovers

# Safe Windows maintenance tasks & Startup items audit (dry-run list)
atlas --json optimize
# Run a specific reversible maintenance task (flush_dns | rebuild_icon_thumb_cache | empty_recycle_bin | clean_broken_shortcuts)
atlas --json optimize --run flush_dns

# Whitelist management
atlas --json whitelist list
atlas --json whitelist add "C:\Projects\Important" --label "Important"
atlas --json whitelist remove "C:\Projects\Important"
```

### 2. Project Discovery, Health & Non-Destructive Exports
```powershell
atlas --json scan
atlas --json roots add "C:\path\to\projects" --label "work" --max-depth 5
atlas --json list --kind git --limit 50
atlas --json show <project_id>
atlas --json health <project_id> --detail
atlas --json size <project_id_1> <project_id_2>
atlas --json triage <project_id> --expected-rev 0 --bucket 3 --note "Archive" --add-tag archive

# Two-phase verified exports
atlas --json plan create --kind export-digest --digest-format both --out "C:\Exports" <project_id>
atlas --json plan create --kind export-zip --out "C:\Exports" <project_id>
atlas --json plan create --kind export-bundle --out "C:\Exports" <project_id>
atlas --json exec <plan_id>
atlas --json reconcile
```
