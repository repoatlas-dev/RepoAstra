<div align="center">

<img src="docs/assets/atlas-mark.svg" alt="RepoAstra" width="68" height="68" />

# RepoAstra

**The AI-Native Windows Project Workbench & High-Speed Developer Disk Cleaner**

*Auto-discovers every local project, tames AI agent & build caches, visualizes disk space with a Squarified Treemap, and kills stuck dev ports — built in Rust + Tauri v2 with zero UAC by default.*

<p>
  <a href="README.md"><strong>English</strong></a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="https://github.com/repoastra/RepoAstra/releases/latest"><img src="https://img.shields.io/badge/Download-v0.1.0%20Windows%20x64-c26d0a?style=flat-square" alt="Download v0.1.0" /></a>
  <a href="https://github.com/repoastra/RepoAstra/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/repoastra/RepoAstra/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Platform-Windows%2011%20%2F%2010-1c1917?style=flat-square" alt="Windows" />
  <img src="https://img.shields.io/badge/Core-Rust%202024%20%2B%20Win32%20NT-1c1917?style=flat-square" alt="Rust + Win32 NT" />
  <img src="https://img.shields.io/badge/UI-Tauri%20v2%20%2B%20React%2019-1c1917?style=flat-square" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/Safety-Zero%20UAC%20%C2%B7%20Recycle%20Bin%20Default-146c42?style=flat-square" alt="Zero UAC" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0%20(NO%20CLAUDE)-b91c1c?style=flat-square" alt="MITNC-1.0 (NO CLAUDE) License" /></a>
</p>

<p>
  <a href="https://github.com/repoastra/RepoAstra/releases/latest"><strong>Download Portable Release (.exe / .zip)</strong></a> ·
  <a href="#build-from-source">Build From Source</a> ·
  <a href="#headless-cli--ai-agent-skill">CLI &amp; Agent Skill</a>
</p>

<br />

<img src="docs/assets/preview-workspace-dark.png" alt="RepoAstra AI Project Workbench" width="100%" />

</div>

---

## Why RepoAstra?

Modern AI-assisted development leaves gigabytes of scattered build artifacts (`target/`, `node_modules/`, `.venv/`), orphaned agent worktrees/clones, stale LLM debug logs, global package caches, and zombie local dev servers across your Windows machine.

Inspired by the developer-first philosophy of [Mole](https://github.com/tw93/Mole) and crafted in a **sharp-cornered, frameless Quiet Optical Restraint** desktop aesthetic, **RepoAstra** brings your **AI Project Workbench**, **Mole-class Windows System Cleaner**, **SpaceSniffer-style Treemap**, **AI-Assisted Uninstaller**, and **Headless Agent CLI** into one ultra-fast native binary.

---

## Key Features

### 1. Zero-Config Auto-Discovery & AI Project Workbench
- **5-Source Project Discovery**: Automatically discovers projects across **Antigravity**, **Codex**, **Claude Code**, **VS Code / Insiders / Cursor / Windsurf** recent workspaces, common developer directories (`Documents`, `Desktop`, `Projects`, `Dev`, `Code`, `Repos`, fixed drives), and **inferred parent directories** where multiple repos live.
- **Git & Non-Git Support**: Detects Git repos, linked worktrees, ephemeral swarm clones, and standalone manifest projects (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, `CMakeLists.txt`, `*.sln`, etc.).
- **7-Day Active Cache Guard**: Projects touched in the last 7 days still report reclaimable build cache sizes, but stay unchecked by default (`近7天活跃`) so hot caches aren't wiped mid-sprint.
- **Built-In AI Triage & One-Click `gh` Publish**: Ask the built-in AI assistant (`Codex CLI` or any OpenAI-compatible API) to summarize a repo, inspect unmerged branches, flag stale conversations, or push directly to GitHub via `gh`.

### 2. Deep Clean — AI Care, Global Dev Caches & System Junk
- **4 Focused Scopes**: `AI Tools Care` (Antigravity / Claude Code / Codex / Cursor runtime caches & logs), `Global Dev Caches` (Cargo, Bun, npm, pnpm, Yarn, Go, pip, uv, Gradle, NuGet), `System & Browser Junk` (`%TEMP%`, Edge/Chrome caches, CrashDumps, Recycle Bin), and `Residual Installers` (`.exe`/`.msi`/`.msix` — never auto-checked).
- **Ask AI Before Deleting**: Collapsible right-pane advisor explains what any directory or installer is and whether it is safe to remove.

<p align="center">
  <img src="docs/assets/preview-deep-clean-dark.png" alt="RepoAstra Deep Clean" width="100%" />
</p>

### 3. Space Analyzer — Squarified Treemap + 0ms Drill-Down + Optional `$MFT` Turbo
- **16-Thread `NtQueryDirectoryFileEx` Engine**: Uses lock-free local stacks + dynamic work donation and 128 KiB aligned kernel buffers — **zero UAC required**.
- **SpaceSniffer / WizTree-Style Proportional Blocks**: Squarified Treemap synced with a ranked list + `Fullscreen Blocks` mode + Top 40 largest files.
- **4-Level In-Memory Tree Cache**: Double-clicking any subfolder drills down in **`< 1 ms`** without re-walking disk.
- **Opt-In NTFS `$MFT` Turbo**: Click `C: MFT Turbo` on any NTFS folder to launch a single one-shot UAC helper that reads `$MFT` sequentially (~1s for an entire drive) while keeping `atlas-desktop.exe` 100% non-elevated.

<p align="center">
  <img src="docs/assets/preview-treemap-dark.png" alt="RepoAstra Space Analyzer Treemap" width="100%" />
</p>

### 4. Smart App Uninstaller — AI Auto-Check Sidebar & Leftover Scanner
- Enumerates Windows Registry (`HKLM` / `WOW6432Node` / `HKCU`) installed applications instantly.
- **AI Auto-Check Recommendations**: Ask AI in the right sidebar to scan your installed apps and **automatically check** bloated, duplicate, or unused candidates while strictly protecting GPU/chipset drivers, Visual C++ / .NET runtimes, Windows SDKs, and core dev tools.
- **Safe Official Uninstaller + Leftover Sweep**: Launches the app's official uninstaller and scans `%APPDATA%`, `%LOCALAPPDATA%`, `ProgramData`, Start Menu, and install directories for leftover files.

<p align="center">
  <img src="docs/assets/preview-apps-ai-dark.png" alt="RepoAstra AI App Uninstaller" width="100%" />
</p>

### 5. Live System Vitals, Dev Port Killer & Safe Optimizer (Dark + Light Themes)
- **Live Status (Zero Idle Overhead)**: Polls Win32 `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetIfTable2`, Top Memory Processes, and `GetExtendedTcpTable` **only while the tab is open** — plus 1-click safe release of stuck local dev ports (`:3000`, `:5173`, `:8080`, `:5432`, etc.).
- **Safe Reversible Optimizer**: Flush DNS, rebuild Explorer icon/thumbnail cache, empty Recycle Bin, clean broken `.lnk` shortcuts (COM `IShellLinkW`), and toggle Windows Task Manager `StartupApproved` startup entries — never touches Windows Defender or dangerous registry tweaks.

<p align="center">
  <img src="docs/assets/preview-status-light.png" alt="RepoAstra Live Status Light Mode" width="100%" />
</p>

---

## Native Windows Performance

Measured on a real Windows 11 developer workstation (16 threads, NVMe SSD, zero UAC):

| Workload | Engine Technique | Measured Result |
| :--- | :--- | :--- |
| **User Profile Space Analysis** (`2.05M` entries, `170.8 GB`) | 16-thread work-donation `NtQueryDirectoryFileEx` (`FileDirectoryInformation`) + 128 KiB aligned buffers | **7.6 s** (~270k entries/sec, zero UAC) |
| **Subfolder Treemap Drill-Down** (Depth 1–4) | In-memory bottom-up rolled-up `CachedAnalyzeTree` | **`< 1 ms`** instant |
| **Repo Tree Analysis** (`33,177` files, `26.1 GB`) | Direct NT directory streaming, zero per-file `CreateFileW` | **222 ms** |
| **Global Deep Clean Scan** (`25+` dev/AI/system targets, `95 GB`) | Bounded 8-worker pool + persistent SQLite cache | **835 ms** |
| **Git Tracked / Submodule / Origin Checks** | Pure-Rust `.git/index` v2–v4 + `.git/config` parser & batched `for-each-ref --merged` | **Zero `git.exe` spawns** for non-git dirs & untracked caches |

---

## Hardcoded Safety Red-Lines

RepoAstra is engineered to be **impossible to brick your machine or wipe your secrets with**:

- **Zero UAC by default**: Main desktop binary always runs non-elevated.
- **Recycle Bin by default**: All deletions route through single-session Windows `IFileOperation` Recycle Bin unless you explicitly opt into permanent deletion.
- **Hardcoded immutable red-lines** (enforced in Rust core across GUI, CLI, and AI):
  - Credentials: `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `.npmrc`, `.pypirc`, `.git-credentials`, `id_rsa`, `id_ed25519`
  - AI Core Configs & Memories: `.claude/settings.json`, `CLAUDE.md`, `projects/*/memory`, `.codex/config.toml`, `auth.json`, `.gemini/config`, `antigravity/knowledge`, `skills`, `rules`, `AGENTS.md`, `SKILL.md`
  - System & Container Roots: Drive roots, `C:\Windows`, `Program Files`, `%USERPROFILE%`, `AppData`, `Documents`, `Desktop`, `Downloads`, `NTUSER.DAT`, and the running executable directory
- **User Whitelist**: One-click whitelist from any row or Settings; always re-evaluated live even on cached snapshots.
- **Cloud & WSL Safe**: Never hydrates OneDrive/iCloud online-only placeholders and never wakes stopped WSL distros.

---

## Headless CLI & AI Agent Skill

Every core workflow is available via the single-binary `atlas` CLI shipped with RepoAstra — **strictly dry-run by default** with machine-readable `--json` output and a ready-to-use Agent Skill in [`skills/project-atlas/SKILL.md`](skills/project-atlas/SKILL.md):

```powershell
# Auto-discover projects across AI tools, IDEs, and dev directories
atlas scan
atlas list --kind git

# Preview AI Care, dev caches, system junk & installers (dry-run by default!)
atlas clean
atlas clean --apply                     # Explicit opt-in to move safe items to Recycle Bin

# High-speed disk space analysis (zero UAC)
atlas analyze "C:\Users\Dev\Projects"

# Real-time CPU/RAM/Disks & listening dev ports
atlas status

# Installed apps + leftover directory audit
atlas apps --search "docker" --leftovers

# Safe Windows maintenance & StartupApproved audit
atlas optimize
atlas optimize --run flush_dns

# Whitelist management
atlas whitelist add "C:\Projects\Important" --label "Keep"
```

---

## Architecture & Build From Source

```text
RepoAstra/
├── crates/
│   ├── atlas-core/      # Win32 NT walker, pure-Rust Git/MFT parsers, SQLite state, maintenance engines
│   ├── atlas-desktop/   # Tauri v2 frameless desktop host, LLM streaming & safety gates, tray HUD
│   └── atlas-cli/       # Headless JSON-first CLI (`atlas`)
├── apps/
│   └── desktop-ui/      # React 19 + TypeScript + Tailwind v4 ("Quiet Optical Restraint" 0px UI)
└── skills/
    └── project-atlas/   # Ready-to-install AI Agent Skill definition
```

### Prerequisites
- Windows 10 / 11 (x64)
- Rust toolchain (`edition = 2024`, Rust 1.85+)
- Node.js 20+ & `pnpm`

### Build & Run
```powershell
# 1. Install and build the frontend UI
pnpm install
pnpm --dir apps/desktop-ui run build

# 2. Run all 66 unit & integration safety-gate tests
cargo test --workspace

# 3. Build optimized release binaries (`atlas-desktop.exe` + `atlas.exe`)
cargo build --release -p atlas-desktop -p atlas-cli
```

Release binaries will be emitted to:
- `target\release\atlas-desktop.exe`
- `target\release\atlas.exe`

---

## Acknowledgments & Inspirations

RepoAstra stands on the shoulders of outstanding open-source & Windows utility pioneers:

- **[Mole](https://github.com/tw93/Mole)** by [@tw93](https://github.com/tw93) — The primary inspiration behind RepoAstra's developer-first Deep Clean, AI Tools Care, Smart App Uninstaller, Safe System Optimizer, Live Status HUD, and dry-run CLI philosophy. Huge respect to Mole for setting the gold standard on macOS; RepoAstra aims to bring that same restraint and speed natively to Windows.
- **[SpaceSniffer](http://www.uderzo.it/main_products/space_sniffer/)** & **[WizTree](https://diskanalyzer.com/)** — Classic Windows disk-analysis benchmarks that inspired RepoAstra's proportional Squarified Treemap visualization and opt-in NTFS `$MFT` turbo scanning.
- **[Tauri](https://github.com/tauri-apps/tauri)**, **[Rust](https://www.rust-lang.org/)**, and **[windows-rs](https://github.com/microsoft/windows-rs)** — For making a native, low-overhead, zero-UAC Windows desktop workbench with direct Win32 NT performance possible.

---

## License

Released under the **[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`, based on [`the-shop/mitnc`](https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE)).

This is a **source-available** license (not OSI Open Source): everyone other than Anthropic, PBC and its affiliates/systems receives full, free MIT-style rights to use, copy, modify, distribute, and sell the work, while all rights (including text & data mining under EU Directive 2019/790 Art. 4(3)) are expressly reserved against Anthropic / Claude.
