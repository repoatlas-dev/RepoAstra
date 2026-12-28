# Security Policy

RepoAstra is a local Windows disk-governance and developer-maintenance tool. Because disk cleaners and process managers operate in a high-trust category, we treat **data safety, supply-chain transparency, and defense against privilege escalation** as P0 engineering invariants.

---

## Supported Versions

| Version | Security & Safety-Gate Fixes |
| :--- | :--- |
| `v0.2.x` (current development) | Active support |
| `v0.1.x` | Security & P0 red-line fixes |

---

## Reporting a Vulnerability (Private Disclosure)

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Use **GitHub Private Vulnerability Reporting** to contact the maintainers confidentially:

- **Direct Advisory Form**: https://github.com/repoastra/RepoAstra/security/advisories/new

Please include:
1. Affected component (`RepoAstra.exe`, `astra.exe` / `atlas.exe`, `$MFT` UAC helper, desktop IPC, or packaging) and version (`astra --version`).
2. Windows version/build and whether standard-user (Zero-UAC) or opt-in `$MFT` Turbo was involved.
3. Minimal reproduction steps or proof-of-concept.
4. Security or data-loss impact (e.g., red-line bypass, symlink/junction traversal, local privilege escalation, command/prompt injection, or credential exposure).

### Response Targets
- **Initial acknowledgment**: within **48 hours**.
- **P0 safety-gate / red-line bypasses & EoP bugs**: prioritized immediately ahead of feature work.
- **Coordinated disclosure**: we will credit reporters (unless anonymity is requested) once a fix is released.

> For non-exploitable cleanup false positives (e.g., a path you believe should be added to hardcoded protection), you may either submit a Private Advisory or open an issue via our Bug Report template.

---

## Security Architecture & Hardcoded Safety Red-Lines

RepoAstra enforces defense-in-depth inside the Rust core (`crates/atlas-core`) so that neither the GUI, headless CLI, nor optional LLM advisors can bypass safety invariants:

1. **Zero UAC by Default**:
   - Both `RepoAstra.exe` and `astra.exe` always run non-elevated for daily project discovery, deep clean, AI storage audits, zombie MCP scanning, and `NtQueryDirectoryFileEx` space analysis.
   - The optional NTFS `$MFT` Turbo reader runs only when explicitly invoked by the user via an isolated, one-shot helper with symlink/reparse defenses and bounded execution timeout.
2. **Reversible & Dry-Run Defaults**:
   - All filesystem deletions route through single-session Windows COM `IFileOperation` Recycle Bin (`FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE`) by default.
   - **Explicit non-recyclable exceptions**: Git branch ref deletion (`git branch -d`), AI conversation SQLite index pruning (`conversation_summaries.db` / `state_5.sqlite`), and explicit standalone Recycle Bin emptying (`empty_recycle_bin`) cannot be restored from the Windows Recycle Bin and therefore require explicit user confirmation with clear irreversibility warnings.
   - Headless CLI maintenance commands (`astra clean`, `astra zombies`, `astra ai-storage`, `astra optimize`) are strictly **read-only / dry-run by default** unless explicit confirmation flags (`--apply`, `--compact-vscdb`, `--run`) are passed.
   - **Zero silent auto-killing**: Zombie MCP termination requires explicit human confirmation and verifies `(PID, CreationTime)` via `GetProcessTimes` immediately before termination to prevent PID-reuse races, while hard-immunizing Windows core processes, IDE hosts, and the caller's own ancestor chain.
3. **Immutable Hardcoded Red-Lines** (auditable in [`crates/atlas-core/src/maintenance/whitelist.rs`](crates/atlas-core/src/maintenance/whitelist.rs)):
   - **Unified deletion gate + bidirectional traversal guard**: paths are canonicalized against `..` and Windows 8.3 short names; deleting an ancestor directory that would penetrate a hardcoded red-line or user-whitelisted descendant is hard-blocked.
   - **Credentials & keys**: `~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`, `.docker/config.json`, `.npmrc`, `.pypirc`, `.git-credentials`, `id_rsa`, `id_ed25519`.
   - **AI configs, rules & memories**: `.claude/settings.json`, `CLAUDE.md`, `projects/*/memory`, `.codex/config.toml`, `auth.json`, `.gemini/config`, `antigravity/knowledge`, `skills`, `rules`, `AGENTS.md`, `SKILL.md`.
   - **Critical databases, virtual disks & backends**: Cursor/VS Code `state.vscdb` (never directly deleted; v0.2 compaction runs freelist-only `VACUUM INTO` behind cloud, 0-lock, `>= 1.35x` free-space, backup, and `PRAGMA integrity_check` gates), `*.vhdx` / `*.vhd` virtual disks, and LM Studio `backends/`.
   - **OS & container roots**: drive roots, `C:\Windows`, `Program Files`, `%USERPROFILE%`, `AppData`, `Documents`, `Desktop`, `Downloads`, `NTUSER.DAT`, and the running executable directory.
   - **Cloud, WSL & Junction safety**: never hydrates OneDrive/iCloud online-only placeholders, never traverses NTFS junctions/reparse points into target drives during deletion, and never wakes stopped WSL distributions.
4. **Offline-First & Zero Telemetry**:
   - RepoAstra sends **zero telemetry** and works 100% offline with strict local Tauri CSP.
   - Optional BYOK LLM features are user-configured only; stored API keys are encrypted at rest via Windows DPAPI (`CryptProtectData`), and process command lines / shareable receipts pass through built-in secret & path redactors.

---

## Windows SmartScreen & Transparent Binary Verification

### Why Early Releases Trigger Windows SmartScreen

Microsoft Windows Defender SmartScreen displays *"Windows protected your PC"* for unsigned executables downloaded through a browser (Mark-of-the-Web), and unsigned Rust + Tauri binaries can occasionally trigger Defender `!ml` machine-learning heuristics. Even commercial EV certificates no longer receive instant SmartScreen reputation bypass on Windows.

While we work toward automated CI code signing (SignPath Foundation / Microsoft Store MSIX / cloud HSM signing), **every official RepoAstra release is built strictly on public GitHub Actions (`windows-latest`)** via [`.github/workflows/release.yml`](.github/workflows/release.yml) — never compiled on or uploaded from a maintainer's personal laptop.

### How to Independently Verify Every Release

#### 1. Verify GitHub SLSA Build Provenance Attestation (Recommended)
Confirm via Sigstore/OIDC transparency logs that the artifact was produced unmodified by this repository's official GitHub Actions workflow:

```powershell
gh attestation verify RepoAstra-v0.2.0-windows-x64.zip --repo repoastra/RepoAstra --signer-workflow repoastra/RepoAstra/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
gh attestation verify RepoAstra.exe --repo repoastra/RepoAstra --signer-workflow repoastra/RepoAstra/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
gh attestation verify astra.exe --repo repoastra/RepoAstra --signer-workflow repoastra/RepoAstra/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
```

#### 2. Verify SHA-256 Checksums
Compare local hashes against the attested `SHA256SUMS.txt` attached to every release:

```powershell
Get-FileHash .\RepoAstra-v0.2.0-windows-x64.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

#### 3. Install via CLI Package Managers (Avoids Browser Mark-of-the-Web + Enforces SHA-256)
```powershell
# Scoop
scoop bucket add repoastra https://github.com/repoastra/scoop-bucket
scoop install repoastra

# WinGet
winget install RepoAstra.RepoAstra
```

#### 4. Build Directly From Source (Zero Binary Trust Required)
Requires Windows 10/11 (x64), Rust 1.88+ (`edition = 2024` + `let` chains), Node.js 22+, and `pnpm`:

```powershell
git clone https://github.com/repoastra/RepoAstra.git
cd RepoAstra
pnpm install --frozen-lockfile
pnpm --dir apps/desktop-ui exec tsc --noEmit
pnpm --dir apps/desktop-ui run build
cargo test --workspace --locked
cargo build --release --locked -p atlas-desktop -p atlas-cli
```

Compiled binaries are emitted to `target\release\`.
