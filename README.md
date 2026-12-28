<div align="center">

<img src="docs/assets/atlas-mark.svg" alt="RepoAstra" width="68" height="68" />

# RepoAstra

**Zero-UAC Windows & WSL2 Developer Workbench and High-Speed Space Engine**

*Tame AI agent caches, hunt zombie MCP processes, audit Ollama / Hugging Face / Cursor `state.vscdb` & WSL2 VHDX, and visualize drives with a `<1 ms` Squarified Treemap — one native Rust + Tauri v2 binary, Recycle Bin by default.*

<p>
  <a href="README.md"><strong>English</strong></a> ·
  <a href="README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="https://github.com/repoastra/RepoAstra/releases/latest"><img src="https://img.shields.io/github/v/release/repoastra/RepoAstra?style=flat-square&color=c26d0a&label=Release" alt="Latest Release" /></a>
  <a href="https://github.com/repoastra/RepoAstra/releases"><img src="https://img.shields.io/github/downloads/repoastra/RepoAstra/total?style=flat-square&color=1c1917&label=Downloads" alt="Total Downloads" /></a>
  <a href="https://github.com/repoastra/RepoAstra/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/repoastra/RepoAstra/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/Safety-Zero%20UAC%20%C2%B7%20Recycle%20Bin%20Default-146c42?style=flat-square" alt="Zero UAC Recycle Bin Default" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0%20(Source--Available)-57534e?style=flat-square" alt="MITNC-1.0 Source-Available License" /></a>
</p>

<p>
  <a href="#quick-install"><strong>Quick Install (Scoop / WinGet / ZIP)</strong></a> ·
  <a href="#whats-new-in-v02-preview">v0.2 Highlights</a> ·
  <a href="#how-repoastra-compares">Comparison</a> ·
  <a href="#transparent-security--verification">Security &amp; Verification</a> ·
  <a href="#headless-cli--ai-agent-skill">CLI &amp; Skill</a> ·
  <a href="#build-from-source">Build From Source</a>
</p>

<br />

<img src="docs/assets/preview-treemap-dark.png" alt="RepoAstra Zero-UAC Squarified Treemap Space Analyzer" width="100%" />

</div>

---

## Quick Install

Install via a CLI package manager (avoids browser Mark-of-the-Web prompts and verifies SHA-256 automatically) or grab the zero-UAC portable archive:

```powershell
# Option 1: Scoop (Self-hosted bucket — Zero UAC, SHA-256 verified, shims RepoAstra.exe + astra + atlas)
scoop bucket add repoastra https://github.com/repoastra/scoop-bucket
scoop install repoastra

# Option 2: WinGet (manifest template in packaging/winget/RepoAstra.RepoAstra.yaml)
winget install RepoAstra.RepoAstra
```

- **Portable ZIP (No installer, zero UAC)**: Download `RepoAstra-v*-windows-x64.zip` from [GitHub Releases](https://github.com/repoastra/RepoAstra/releases/latest) — bundles `RepoAstra.exe`, headless `astra.exe`, `atlas.exe` (transition alias through v0.4), `README`, and `LICENSE`; accompanied on each release by `SHA256SUMS.txt` and GitHub SLSA Build Provenance Attestations.
- **Manifest templates**: [`packaging/scoop/repoastra.json`](packaging/scoop/repoastra.json) · [`packaging/winget/RepoAstra.RepoAstra.yaml`](packaging/winget/RepoAstra.RepoAstra.yaml).

---

## Why RepoAstra?

Modern Windows development with **Cursor, Claude Code, Codex, Antigravity, Ollama, Hugging Face, and WSL2** creates a new class of disk and runtime failure modes that traditional PC cleaners and raw disk analyzers cannot understand:

- **Silent disk black holes**: `target/`, `node_modules/`, orphaned agent worktrees, 20–100+ GB Cursor `state.vscdb` SQLite bloat, 50–400 GB Cline/Roo shadow Git snapshots, interrupted Ollama `*-partial*` blobs, Windows Hugging Face 2x physical symlink copies, and non-shrinking WSL2 `.vhdx` disks.
- **Windows zombie MCP storms**: Because Windows has no `SIGHUP` and does not reparent orphans to `PPID=1`, crashed or reloaded IDEs leave behind dozens of headless `node.exe` / `python.exe` / `uvx` MCP subprocesses until virtual memory hits `STATUS_COMMITMENT_LIMIT (0xC000012D)`.
- **Enterprise & safety friction**: Raw `$MFT` scanners require constant UAC elevation (broken on locked-down corporate laptops), while generic `rm -rf` cache cleaners wipe active build caches and lack Recycle Bin recovery.

**RepoAstra** solves this in **one native Rust 2024 + Tauri v2 desktop binary + headless CLI**, organized into **4 focused views + 1 collapsible System Utilities drawer** (`Projects` · `Clean` · `Space` · `Runtime` + collapsible `Apps / Optimize`) — **100% offline with zero telemetry and zero AI API key required**.

---

## What's New in v0.2 (Preview)

- **Zombie MCP & Orphan Agent Hunter (`Runtime` + `astra zombies`)**: Pure Win32 Zero-UAC 5-signal scanner (`CreateToolhelp32Snapshot`, `GetProcessTimes` anti-PID-reuse parent chains, `NtQueryInformationProcess(ProcessCommandLineInformation = 60)`, `EnumWindows`, `GetExtendedTcpTable`, and dual-sample `GetProcessIoCounters`). Strict `L1` / `L2` / `L3` classification, **zero silent auto-killing** (human confirmation always required), automatic secret redaction (`sk-`, `ghp_`, `Bearer`, `--token`, `--api-key`), and a Triple-Verification Kill Gate.
- **Lossless AI Storage Audit (`Clean -> AI Storage` + `astra ai-storage`)**:
  - **Ollama**: Respects `OLLAMA_MODELS`, runs a fail-closed `manifests/` -> `blobs/sha256-*` DAG check, and isolates safe `*-partial*` ghost chunks and zero-ref orphan blobs without harming shared model layers.
  - **Hugging Face & LM Studio**: Respects `HF_HOME` / `HF_HUB_CACHE` / `HF_XET_CACHE`, flags `*.incomplete` & `hf_xet` cache bloat, detects Windows non-Developer-Mode **2x physical copy symlink degradation** via Win32 File IDs, and hard-protects LM Studio `backends/`.
  - **Cursor / VS Code `state.vscdb` + Cline / Roo Shadow Git**: Read-only SQLite inspection (total size, freelist hole %, top KV prefixes, safe `.backup` removal) plus **zero-row-delete `VACUUM INTO` compaction** behind 4 gates (cloud check, 0-lock check via Restart Manager / exclusive probe, `>= 1.35x` free space with optional `D:\` staging temp directory, and backup + `PRAGMA integrity_check`). Also flags Cline/Roo shadow Git `tasks` bloat and Chrome Gemini Nano (`OptimizationGuideOnDeviceModel`).
  - **WSL2 & Docker `.vhdx` Zero-Wake Discovery**: Reads `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` without waking stopped distros and generates copyable Windows Home (`diskpart`) and Pro (`Optimize-VHD`) shrink scripts (never emits `--allow-unsafe`).
- **Hard-Redacted Shareable Receipts (`astra receipt`) & Treemap Privacy Mask**: Rust-core redaction strips `%USERNAME%`, personal paths, and real repository names before outputting a 5-line plain-text/Markdown receipt or minimalist 0px canvas card — plus a 1-click Treemap `Privacy Mask` toggle for clean screenshots and demos.
- **True Bilingual `en-US` / `zh-CN` UI & Unified Binary Naming**: Complete `en-US` / `zh-CN` desktop localization alongside unified `RepoAstra.exe` + `astra.exe` naming (with `atlas.exe` retained as a transition shim through v0.4).

---

## How RepoAstra Compares

RepoAstra is built to complement system-wide instant search tools like **Everything** while unifying developer disk governance, semantic space analysis, and AI runtime hygiene:

| Capability | **RepoAstra** | **Mole for Windows** | **WizTree** | **SpaceSniffer** | **BCUninstaller** | **zclean / Jharu** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Stack & Platform** | Windows (Rust + Tauri v2) | Windows (WinUI 3 GUI; PS/Go CLI) | Windows (Native `$MFT`) | Windows (Native Win32) | Windows (.NET / C#) | Cross-platform (Node CLI / Rust + Tauri) |
| **License & Desktop Price** | Source-available (`MITNC-1.0`, Free¹) | Closed GUI (`$19`) + GPL-3.0 CLI | Closed (Free personal; paid commercial²) | Closed Freeware | Open Source (Apache-2.0) | Open Source (MIT / Apache-2.0) |
| **Default Zero-UAC Fast Scan** | **Yes** (`NtQueryDirectoryFileEx`, 2.05M / 7.6s) | Partial (deep clean / uninstall often UAC) | No (`$MFT` requires Admin/UAC) | Yes (slower legacy walk) | No (Admin/UAC required) | Yes (project/cache scoped) |
| **Squarified Treemap + Opt-In `$MFT`** | **Yes** (`<1 ms` drill-down + 1-shot `$MFT`) | Basic disk view | **Yes** (`$MFT` + Treemap) | Treemap only (no `$MFT`) | No | No |
| **5-Source Project Workbench & 7-Day Guard** | **Yes** (Antigravity / Codex / Claude / IDE / Disk) | No | No | No | No | Jharu checks Git worktrees; no full workbench |
| **Zombie MCP Hunter & Dev Port Killer** | **Yes** (Pure Win32 Zero-UAC, v0.2) | No | No | No | No | `zclean` (Node CLI only); Jharu No |
| **AI Storage Audit (`Ollama` / `HF 2x` / `state.vscdb` / `Cline` / `VHDX`)** | **Yes** (DAG, freelist `VACUUM INTO`, zero-wake VHDX, v0.2) | Skips model stores; no `state.vscdb`/VHDX | No (raw folders) | No (raw folders) | No | Jharu cleans HF/Ollama caches; no `state.vscdb` compaction |
| **App Uninstaller + Leftover Sweep** | **Yes** (Registry-verified + leftover scan) | **Yes** | No | No | **Yes** (deepest bulk uninstaller) | No |
| **Recycle Bin Default + Hardcoded Red-Lines + `--json` CLI** | **Yes** (all three + Agent Skill) | Whitelist + dry-run CLI | Delete confirmation | Manual delete | Safety ratings + backups | Jharu Recycle Bin + tiers; `zclean` CLI JSON |

> ¹ Free for personal and commercial use by all developers and companies except Excluded Parties under [`LICENSE`](LICENSE).  
> ² WizTree is free for personal use and requires a paid license for commercial/business environments.

---

## Core Capabilities

### 1. Zero-Config Auto-Discovery & Project Workbench (`Projects`)
- **5-Source Project Discovery**: Automatically discovers projects across **Antigravity**, **Codex**, **Claude Code**, **VS Code / Insiders / Cursor / Windsurf** recent workspaces, common developer roots (`Documents`, `Desktop`, `Projects`, `Dev`, `Code`, `Repos`, fixed drives), and inferred multi-repo parent directories.
- **Git & Non-Git Support**: Pure-Rust `.git/index` v2–v4 + `.git/config` parsing with zero `git.exe` process storms; detects Git repos, linked worktrees, ephemeral clones, and standalone manifest projects (`Cargo.toml`, `package.json`, `pyproject.toml`, `go.mod`, `CMakeLists.txt`, `*.sln`, etc.).
- **7-Day Active Cache Guard**: Projects touched in the last 7 days still report reclaimable build cache sizes, but remain unchecked by default (`Active <7d`) so hot caches are never wiped mid-sprint.
- **Optional Local/BYOK Triage**: Works 100% offline with zero AI configured; optionally connect local `Codex CLI` or an OpenAI-compatible API for read-only repo summaries and branch review.

<p align="center">
  <img src="docs/assets/preview-workspace-dark.png" alt="RepoAstra Project Workbench" width="100%" />
</p>

### 2. Deep Clean & AI Storage Center (`Clean`)
- **4 Focused Cleanup Scopes**: `AI Tools Care` (Antigravity / Claude Code / Codex / Cursor runtime caches & logs), `Global Dev Caches` (Cargo, Bun, npm, pnpm, Yarn, Go, pip, uv, Gradle, NuGet), `System & Browser Junk` (`%TEMP%`, Edge/Chrome caches, CrashDumps, Recycle Bin), and `Residual Installers` (`.exe`/`.msi`/`.msix` — never auto-checked).
- **AI Storage Audit (v0.2)**: Dedicated lossless inspector for Ollama DAG/`*-partial*`, Hugging Face `hf_xet` & Windows 2x copy bloat, Cursor/VS Code `state.vscdb` freelist compaction, Cline/Roo shadow Git, Chrome Gemini Nano, and WSL2 `.vhdx`.

<p align="center">
  <img src="docs/assets/preview-deep-clean-dark.png" alt="RepoAstra Deep Clean" width="100%" />
</p>

### 3. Space Analyzer — Squarified Treemap, `<1 ms` Drill-Down & Opt-In `$MFT` (`Space`)
- **Direct Win32 NT Directory Streaming (Zero UAC)**:
  - [`fast_walk.rs`](crates/atlas-core/src/platform/windows/fast_walk.rs): Default zero-UAC directory walker (`fast_dir_stats` / `stream_dir_wide_nt`) streams `ntdll!NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)` (automatic fallback to `NtQueryDirectoryFile` & `FileDirectoryInformation` for exFAT/FAT32/SMB) using **64 KiB** 8-byte-aligned kernel transfer buffers (`DIR_BUF_U64_LEN = 8192`) with 64-bit `FileId` hardlink deduplication and zero heap allocation per regular file.
  - [`analyze.rs`](crates/atlas-core/src/maintenance/analyze.rs): Space Analyzer Treemap runs 8–16 work-donating worker threads over `fast_walk::stream_dir_wide_nt_fast_child` (`FileDirectoryInformation`) with per-worker **128 KiB** aligned buffers (`vec![0u64; 16384]`) and a 4-level in-memory `CachedAnalyzeTree` for **`< 1 ms`** subfolder drill-down.
- **Opt-In NTFS `$MFT` Turbo**: Click `C: MFT Turbo` on any NTFS folder to launch a single isolated, one-shot UAC helper that reads `$MFT` sequentially while keeping `RepoAstra.exe` 100% non-elevated.

### 4. Runtime Vitals, Zombie MCP Hunter & Dev Port Killer (`Runtime`)
- **Zero Idle Overhead**: Polls Win32 `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetIfTable2`, Top Memory Processes, and `GetExtendedTcpTable` **only while the tab is open**.
- **One-Click Port Release & Zombie MCP Hunter**: Safely free stuck local dev ports (`:3000`, `:5173`, `:8080`, `:5432`) and review/terminate verified orphaned MCP subprocesses with zero silent auto-killing.

<p align="center">
  <img src="docs/assets/preview-status-light.png" alt="RepoAstra Live Runtime Status Light Mode" width="100%" />
</p>

### 5. Collapsible System Utilities (`Apps` & `Optimize`)
- **Smart App Uninstaller**: Instant Windows Registry (`HKLM` / `WOW6432Node` / `HKCU`) enumeration, backend-verified official uninstaller execution, `%APPDATA%` / `%LOCALAPPDATA%` / `ProgramData` / Start Menu leftover sweep, and optional AI candidate triage protecting GPU/chipset drivers, runtimes, and core dev tools.
- **System Maintenance & Startup Optimizer**: Reversible DNS flush, Explorer icon/thumbnail cache rebuild, broken `.lnk` shortcut cleanup (COM `IShellLinkW`), and Windows Task Manager `StartupApproved` startup toggling — plus an explicitly confirmed, irreversible Recycle Bin empty action. Never touches Windows Defender or risky registry tweaks.

<p align="center">
  <img src="docs/assets/preview-apps-ai-dark.png" alt="RepoAstra Smart App Uninstaller" width="100%" />
</p>

---

## Native Windows Performance

Measured on a Windows 11 developer workstation (16 logical threads, NVMe SSD, zero UAC):

| Workload | Verified Engine Implementation | Measured Result |
| :--- | :--- | :--- |
| **User Profile Space Analysis** (`2.05M` entries, `170.8 GB`) | `analyze.rs` 8–16 thread work-donation `NtQueryDirectoryFileEx` (`FileDirectoryInformation`, 128 KiB per-worker buffer over `fast_walk.rs`) | **7.6 s** (~270k entries/sec, zero UAC) |
| **Subfolder Treemap Drill-Down** (Depth 1–4) | In-memory bottom-up rolled-up `CachedAnalyzeTree` | **`< 1 ms`** instant |
| **Repo Tree & Dir Sizing** (`33,177` files, `26.1 GB`) | `fast_walk.rs` `NtQueryDirectoryFileEx` (`FileIdFullDirectoryInformation`, **64 KiB** aligned buffer `DIR_BUF_U64_LEN = 8192`, zero per-file `CreateFileW`) | **222 ms** |
| **Global Deep Clean Scan** (`25+` dev/AI/system targets, `95 GB`) | Bounded 8-worker pool + persistent SQLite cache | **835 ms** |
| **Git Tracked / Submodule / Origin Checks** | Pure-Rust `.git/index` v2–v4 + `.git/config` parser (`git/fast.rs`) | **Zero `git.exe` spawns** for non-git dirs & untracked caches |

---

## Transparent Security & Verification

Disk cleaners and process managers demand verifiable proof, not marketing claims. RepoAstra ships a **4-part transparency & safety guarantee** (full details in [`SECURITY.md`](SECURITY.md)):

1. **CI-Only Builds, SLSA Provenance & SmartScreen Transparency**:
   - Every official release is built exclusively on GitHub Actions (`windows-latest`, see [`.github/workflows/release.yml`](.github/workflows/release.yml)) — never uploaded from a developer laptop — and ships with `SHA256SUMS.txt` and GitHub **`actions/attest-build-provenance`** attestations.
   - Early unsigned releases may trigger a Windows SmartScreen prompt when downloaded via a browser. Verify any artifact independently before running, install via Scoop/WinGet, or build from source:
     ```powershell
     gh attestation verify RepoAstra-v0.2.0-windows-x64.zip --repo repoastra/RepoAstra --signer-workflow repoastra/RepoAstra/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
     Get-FileHash .\RepoAstra-v0.2.0-windows-x64.zip -Algorithm SHA256
     ```
2. **100% Offline, Zero Telemetry, Zero Required AI**:
   - Works completely offline with no telemetry endpoints, no background adware/daemons, and strict local Tauri CSP. Audit the underlying Windows NT and Git engines directly in [`fast_walk.rs`](crates/atlas-core/src/platform/windows/fast_walk.rs) and [`git/fast.rs`](crates/atlas-core/src/git/fast.rs).
3. **Immutable Rust Core Red-Lines & Reversible Actions**:
   - Every deletion routes through a single Rust core gate ([`whitelist.rs`](crates/atlas-core/src/maintenance/whitelist.rs) & [`recycle.rs`](crates/atlas-core/src/platform/windows/recycle.rs)) using Windows `IFileOperation` Recycle Bin by default, path canonicalization (`..` / 8.3 short-path defense), bidirectional ancestor checks, NTFS junction non-traversal, cloud-placeholder skip, and WSL zero-wake guarantees.
   - Hard-protected zones: `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.git-credentials`, `id_rsa`, `id_ed25519`, `.claude/settings.json`, `CLAUDE.md`, `projects/*/memory`, `.codex/config.toml`, `auth.json`, `.gemini/config`, `antigravity/knowledge`, `skills`, `rules`, `AGENTS.md`, `SKILL.md`, `state.vscdb`, `*.vhdx`/`*.vhd`, LM Studio `backends/`, OS/user container roots, and the running binary directory.
4. **Honest Licensing Clarity**:
   - Currently distributed under [`MITNC-1.0`](LICENSE) (**source-available**, not OSI Open Source — see [License](#license) below for exact scope).

---

## Headless CLI & AI Agent Skill

Every core workflow is exposed via the single-binary **`astra`** CLI (`atlas` remains bundled as a compatibility alias through v0.4) — **strictly dry-run by default** with machine-readable `--json` output and an upgraded Agent Skill in [`skills/repoastra/SKILL.md`](skills/repoastra/SKILL.md) (legacy [`skills/project-atlas/SKILL.md`](skills/project-atlas/SKILL.md)):

```powershell
# Hunt zombie MCP servers & orphaned agent processes (Zero-UAC read-only by default!)
astra --json zombies
astra --json zombies --apply            # Explicit confirmation required; triple-verified kill gate

# Lossless AI storage audit (Ollama, HF hf_xet/2x copies, Cursor state.vscdb, Cline, WSL2 VHDX)
astra --json ai-storage
astra --json ai-storage --compact-vscdb "<path-to-state.vscdb>" --temp-dir "D:\Temp"

# Generate a 100% local privacy-redacted 5-line cleanup receipt
astra --json receipt --locale en

# Auto-discover projects across AI tools, IDEs, and dev roots
astra scan
astra list --kind git

# Preview AI Care, dev caches, system junk & installers (dry-run by default!)
astra clean
astra clean --apply                     # Explicit opt-in to move safe items to Recycle Bin

# High-speed disk space analysis (zero UAC), live ports, apps & reversible optimizer
astra analyze "C:\Users\Dev\Projects"
astra status
astra apps --search "docker" --leftovers
astra optimize
astra optimize --run flush_dns
astra whitelist add "C:\Projects\Important" --label "Keep"
```

---

## Architecture & Build From Source

```text
RepoAstra/
├── crates/
│   ├── atlas-core/        # Win32 NT walker (64 KiB/128 KiB), pure-Rust Git/MFT, SQLite, zombies, AI storage
│   ├── atlas-desktop/     # Tauri v2 frameless desktop host, safety gates, optional LLM advisor, tray HUD
│   └── atlas-cli/         # Headless JSON-first CLI (`astra` / `atlas`)
├── apps/
│   └── desktop-ui/        # React 19 + TypeScript + Tailwind v4 ("Quiet Optical Restraint" 0px EN/ZH UI)
├── packaging/
│   ├── scoop/             # Self-hosted Scoop bucket manifest template
│   └── winget/            # WinGet portable ZIP manifest template
└── skills/
    ├── repoastra/         # Upgraded AI Agent Skill (`astra zombies`, `ai-storage`, `receipt`, etc.)
    └── project-atlas/     # Legacy compatibility Agent Skill
```

### Prerequisites
- Windows 10 / 11 (x64)
- Rust toolchain (`edition = 2024` + `let` chains, Rust 1.88+)
- Node.js 22+ & `pnpm`

### Build & Run
```powershell
# 1. Install, type-check, and build the frontend UI
pnpm install --frozen-lockfile
pnpm --dir apps/desktop-ui exec tsc --noEmit
pnpm --dir apps/desktop-ui run build

# 2. Run all unit & integration safety-gate tests
cargo test --workspace --locked

# 3. Build optimized release binaries
cargo build --release --locked -p atlas-desktop -p atlas-cli
```

Release binaries are emitted to `target\release\`.

---

## Contributing & Community Rules

Have a Windows AI tool, IDE, or developer cache that silently eats gigabytes of disk space?
- Submit a new path in 60 seconds using our [**Cleanup Rule Request Form**](.github/ISSUE_TEMPLATE/cleanup_rule_request.yml) (requires real Windows verification evidence and a risk assessment; all new community rules start in `review` tier unchecked by default).
- Report bugs or safety false positives via our [**Bug Report Form**](.github/ISSUE_TEMPLATE/bug_report.yml), or disclose security issues privately per [`SECURITY.md`](SECURITY.md).

---

## Acknowledgments & Inspirations

RepoAstra stands on the shoulders of outstanding open-source and Windows utility pioneers:

- **[Mole](https://github.com/tw93/Mole)** by [@tw93](https://github.com/tw93) — A major inspiration behind RepoAstra's developer-first restraint, Deep Clean philosophy, AI Tools Care, safe system maintenance, live status HUD, and dry-run CLI ergonomics. Huge respect to Mole for raising the bar for developer cleanup tools.
- **[SpaceSniffer](http://www.uderzo.it/main_products/space_sniffer/)** & **[WizTree](https://diskanalyzer.com/)** — Classic Windows disk-analysis benchmarks that inspired RepoAstra's proportional Squarified Treemap interaction and opt-in NTFS `$MFT` turbo scanning.
- **[zclean](https://github.com/TheStack-ai/zclean)** & **[Jharu](https://github.com/riponcm/Jharu)** — Inspiring community efforts around orphaned AI coding agent hygiene and developer cache safety that helped sharpen our Windows-native Win32 zombie hunter and lossless AI storage audit.
- **[Tauri](https://github.com/tauri-apps/tauri)**, **[Rust](https://www.rust-lang.org/)**, and **[windows-rs](https://github.com/microsoft/windows-rs)** — For making a native, low-overhead, zero-UAC Windows workbench with direct Win32 NT performance possible.

---

## License

Released under the **[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`, based on [`the-shop/mitnc`](https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE)).

This is a **source-available** license (not OSI Open Source): everyone other than Anthropic, PBC and its affiliates/systems receives full, free MIT-style rights to use, copy, modify, distribute, and sell the work — and Section 2(c) explicitly permits independent developers to use RepoAstra alongside their own tools (including Claude Code) for their own non-Anthropic purposes — while all rights (including text & data mining under EU Directive 2019/790 Art. 4(3)) are expressly reserved against Anthropic / Claude.
