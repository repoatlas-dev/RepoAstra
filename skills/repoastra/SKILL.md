---
name: repoastra
description: Discover and audit Windows & WSL2 dev projects, hunt zombie MCP/agent processes, run lossless AI storage audits (Ollama, Hugging Face, Cursor state.vscdb, Cline/Roo, WSL2 VHDX), analyze disk space with Zero-UAC NtQueryDirectoryFileEx, generate redacted cleanup receipts, and run verified non-destructive exports via the headless `astra` CLI (legacy alias `atlas`; `--json`, strictly dry-run by default).
---

# RepoAstra CLI Workflow (`astra`)

Use this skill whenever the user wants to:
- Hunt and safely clean **zombie MCP servers / orphaned AI coding agent subprocesses** (`node`, `python`, `uvx`, `language_server`, headless browsers) or free stuck local dev ports (`:3000`, `:5173`, `:8080`, `:5432`) on Windows without UAC.
- Audit **heavy local AI storage** without risking data loss: Ollama `manifests/` → `blobs/` DAG & `*-partial*` ghost chunks, Hugging Face `hf_xet` & Windows non-Developer-Mode 2x copy degradation, LM Studio models (`backends/` strictly protected), Cursor/VS Code `state.vscdb` freelist bloat & lossless `VACUUM INTO` compaction, Cline/Roo shadow Git `tasks`, Chrome Gemini Nano, and WSL2/Docker `.vhdx` sizing + copyable Home/Pro shrink scripts.
- Generate **privacy-redacted shareable cleanup/health receipts** (zero usernames, personal paths, or real repository names).
- Discover local projects across Antigravity (`agy`), Codex, Claude Code, VS Code / Insiders / Cursor / Windsurf recent workspaces, and developer roots; inspect Git 3-state branch health; triage projects; or run verified non-destructive exports.
- Run safe local maintenance (AI Care, global dev caches, system junk, residual installers, Zero-UAC disk space analysis, live system/port telemetry, installed app leftover audits, reversible system tasks, and Whitelist management).

> **Binary Naming**: Primary headless CLI binary is **`astra`** (`astra.exe`). Legacy **`atlas`** (`atlas.exe`) remains bundled as a drop-in compatibility alias through v0.4.

## Core Safety Guarantees

- **Strictly dry-run on user targets by default**: `astra zombies`, `astra ai-storage`, `astra receipt`, `astra clean`, `astra analyze`, `astra status`, `astra apps`, `astra optimize`, and `astra whitelist list` NEVER delete user files, compact databases, or terminate processes unless explicit opt-in flags (`--apply`, `--compact-vscdb`, `--run`) are passed **after explicit human confirmation** (note: `clean`/`analyze` may update RepoAstra's internal local cache database).
- **Zero silent auto-killing**: `astra zombies` classifies candidates into `L1 (ConfirmedZombie)`, `L2 (NeedsReview)`, and `L3 (ObserveOnly)`. Agents MUST present the redacted candidate list first and NEVER pass `--apply` without user approval. Termination enforces a Triple-Verification Kill Gate (`PID` + `GetProcessTimes` creation timestamp + hard immunity for OS core processes, active IDE hosts, and the caller's own ancestor chain). Command lines are automatically scrubbed of secrets (`sk-`, `ghp_`, `Bearer`, `--token`, `--api-key`, `KEY=`).
- **Zero row deletion on `state.vscdb`**: `astra ai-storage` NEVER runs `DELETE` on user tables in Cursor/VS Code `state.vscdb`. Opt-in compaction runs freelist-only `VACUUM INTO` behind 4 mandatory gates: cloud-placeholder check, 0-lock verification (never force-kills an open IDE), `>= 1.35x` free disk space (supports `--temp-dir` on another drive such as `D:\Temp` when `C:\` is nearly full), and backup snapshot + `PRAGMA integrity_check`.
- **Bidirectional hardcoded red-lines + user Whitelist**: Enforced at the single deletion gate in `atlas-core` (canonicalized paths against `..` and 8.3 short names, ancestor-directory traversal protection, `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `.claude/settings.json`, `CLAUDE.md`, `.codex/config.toml`, `.gemini/config`, `AGENTS.md`, `SKILL.md`, `state.vscdb`, `*.vhdx`/`*.vhd`, LM Studio `backends/`, OS roots, running binary directory, NTFS junction non-traversal, cloud placeholder skip, and user-whitelisted paths).
- **Hard-redacted receipts**: `astra receipt` enforces redaction inside Rust core so `%USERNAME%`, personal paths, and real repository names are never emitted.
- **Zero-overwrite verified exports**: Every export (`export-digest`, `export-zip`, `export-bundle`) stages atomically outside source trees with Win32 no-replace publish.
- **Strict stdout JSON & Exit Codes**: Always pass `--json` when parsing programmatically; logs go strictly to `stderr`.
  - `0`: success
  - `1`: runtime / validation / execution failure
  - `2`: CLI argument / usage parse error
  - `3`: optimistic CAS revision conflict on `triage`

## Standard Commands

### 1. Zombie MCP & Orphan Agent Hunter (v0.2 — Dry-Run First)
```powershell
# Zero-UAC Win32 5-signal scan for orphaned MCP servers & agent subprocesses (read-only!)
astra --json zombies

# Only after explicit human confirmation, terminate verified L1 zombies (Triple-Verification Kill Gate):
astra --json zombies --apply
```
**Agent Discipline**:
- Present L1 (`ConfirmedZombie`) and L2 (`NeedsReview`) entries with client attribution, MCP/service name, matched project, memory working set, redacted command line, and `reason_en` / `reason_zh`.
- Never auto-terminate L1 or L2 items silently, and never attempt to terminate L3 (`ObserveOnly`) processes.

### 2. Lossless AI Storage Audit & Safe `state.vscdb` Compaction (v0.2)
```powershell
# Read-only semantic audit: Ollama DAG & *-partial*, Hugging Face hf_xet & Win 2x copy check,
# LM Studio (backends protected), Cursor/VS Code state.vscdb freelist & .backup, Cline/Roo shadow Git,
# Chrome Gemini Nano, and zero-wake WSL2/Docker VHDX discovery with copyable Home/Pro shrink scripts
astra --json ai-storage

# Opt-in freelist-only VACUUM INTO compaction (requires IDE fully closed; zero rows deleted):
astra --json ai-storage --compact-vscdb "C:\Users\<You>\AppData\Roaming\Cursor\User\globalStorage\state.vscdb"

# When C:\ has < 1.35x free space, specify a temporary staging directory on another drive (e.g., D:\):
astra --json ai-storage --compact-vscdb "C:\Users\<You>\AppData\Roaming\Cursor\User\globalStorage\state.vscdb" --temp-dir "D:\Temp"
```

### 3. Hard-Redacted Shareable Receipts (v0.2)
```powershell
# Generate a 100% local, privacy-redacted 5-line text/Markdown receipt + structured metrics
astra --json receipt
astra --json receipt --locale en
astra --json receipt --locale zh
```

### 4. Local Maintenance, Disk Space Analysis & Runtime Telemetry (Dry-Run First)
```powershell
# Preview AI Care, global dev caches, system junk, and residual installers (strictly read-only!)
astra --json clean
astra --json clean --category ai_care

# Only after user confirms, move safe default-checked items to Windows Recycle Bin:
astra --json clean --apply

# High-speed disk space analysis (Zero-UAC NtQueryDirectoryFileEx)
astra --json analyze "C:\Users\<You>\Documents"

# Real-time CPU, RAM, drives, top memory processes, and listening dev ports
astra --json status

# Installed apps and safe leftover directory audit
astra --json apps --search "cursor"
astra --json apps --search "cursor" --leftovers

# Safe Windows maintenance tasks & StartupApproved items audit (dry-run list)
astra --json optimize
# Run a specific task (reversible: flush_dns | rebuild_icon_thumb_cache | clean_broken_shortcuts; irreversible, requires explicit confirmation: empty_recycle_bin)
astra --json optimize --run flush_dns

# Whitelist management
astra --json whitelist list
astra --json whitelist add "C:\Projects\Important" --label "Important"
astra --json whitelist remove "C:\Projects\Important"
```

### 5. Project Discovery, Health & Non-Destructive Exports
```powershell
astra --json scan
astra --json roots add "C:\path\to\projects" --label "work" --max-depth 5
astra --json list --kind git --limit 50
astra --json show <project_id>
astra --json health <project_id> --detail
astra --json size <project_id_1> <project_id_2>
astra --json triage <project_id> --expected-rev 0 --bucket 3 --note "Archive" --add-tag archive

# Two-phase verified exports
astra --json plan create --kind export-digest --digest-format both --out "C:\Exports" <project_id>
astra --json plan create --kind export-zip --out "C:\Exports" <project_id>
astra --json plan create --kind export-bundle --out "C:\Exports" <project_id>
astra --json exec <plan_id>
astra --json reconcile
```
