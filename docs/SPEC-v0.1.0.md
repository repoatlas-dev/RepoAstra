# Atlas `v0.1.0` 工程设计规范（Final · 已对齐）

> [!NOTE]
> 本文档为本仓库开工编码的唯一真相源（Single Source of Truth），基于本机 Windows 只读实测与两轮 `codex exec -m gpt-6.2-astra` 对抗式架构评审联合定稿，并合入开工前对齐决议：
> - **命名**：仓库目录保留 `RepoAstra`，产品代号/内部 crates/CLI/Skill 统一使用 **`Atlas`**（`atlas-core`、`atlas-cli`、`atlas-desktop`、`atlas`、`%LOCALAPPDATA%\Atlas`、`skills/project-atlas/SKILL.md`）。
> - **6 个 Triage 桶**（`NULL` = Inbox / 待评估）：`1=Active（活跃主力）`、`2=Keep（长期保留/参考）`、`3=To Archive（待导出归档）`、`4=On Hold（暂停搁置）`、`5=Cleanup（待清理候选）`、`6=Ignore（忽略/临时实验）`。
> - **DDL 补充**：`locations` 增 `display_path`；`projects` 增 `kind ('git'|'bare'|'directory'|'ghost')` 与防重部分唯一索引；`evidence` 增 `last_scan`、`absent_since_s`、`meta`。
> - **默认扫描与打开动作**：空 `scan_roots` 仅运行 3 路 AI 采集 + AI 定点探测 + `antigravity/scratch` & `worktrees` 容器扫描；`terminal` 按 `wt.exe → pwsh.exe → powershell.exe` 探测，`editor` 按 `antigravity → code → cursor` 探测。
> - **质量门禁**：后端（Phase 1~3）完成后，必须经过一轮 `codex exec -m gpt-6.2-astra` 对抗式评审与返工修复，再进入 Phase 4 桌面端开发。

---

## 1. 核心承诺与版本切分

> **Atlas 对源项目不执行写入或删除；任何导出绝不覆盖已有文件；只有通过独立重开/空仓验证的产物才显示成功；每个项目都能清晰回答“为什么被发现、为什么归在这里、哪些信息仍未知”。**

- **`v0.1.0`（本次开工）**：四源只读嗅探与实体归并 → 按需 Git 体检与分支三态诊断 → Win32 防云盘召回 + 硬链接空间估算 → 6 桶 Triage + 备注 + 标签 → `ActionPlan` 5 项红灯预演 → 三大无破坏导出（`ProjectDigest`、干净 ZIP + `ARCHIVE_MANIFEST.md`、仓外自包含 `git bundle`）→ `atlas-cli` (`--json`) + Agent Skill + Tauri 2 三栏桌面工作台。
- **`v0.1.1`**：白名单依赖缓存清理、事务化分支清理（`update-ref --stdin` + 独立 `git worktree remove`）、Win32 `IFileOperation` 强制回收站。
- **`v0.2.0+`**：BYOK AI 断舍离诊断、开源前敏感扫描、`gh` / `rclone` 发布与目录归宗。

---

## 2. 技术栈与 Workspace 骨架

- **Rust Workspace + Tauri 2 + React 19 + TS + Vite + Tailwind v4**
- **单轨受控 `git.exe`**（`v0.1.0` 不引入 `git2` 或 `gix`）
- **SQLite（`rusqlite` bundled + WAL + `foreign_keys=ON` + `busy_timeout=3000`）**
- **Windows 底层**：`windows = "=0.62.2"` 最小 8 个 feature 集（`FindFirstFileExW`、`FileStandardInfo`、`FileIdInfo`、`CfGetPlaceholderStateFromAttributeTag`、`CreateProcessW + JobObject`、`LockFileEx`）

---

## 3. 四实体分层与核心铁律

1. **Evidence → Location → Repository / Checkout → Project** 严格分层：
   - 路径存 `raw_locator`、`path16`（UTF-16LE，绝不靠 `.to_lowercase()` 做主键）、`display_path`；仅对 `file:` URI 按组件解码一次。
   - 物理身份由 `(VolumeSerialNumber[8], FileId128[16])` 确定，路径换物理身份则新建 `Location` 并保留历史证据绑定；位置五态：`present / missing / offline / inaccessible / unresolved`。
   - AI 活 SQLite（`agy` `conversation_summaries.db`、`Codex` `state_5.sqlite`）只读短事务 + `busy_timeout=3000` + 重试，严禁 `immutable=1` 或拷贝 `-wal/-shm`。
   - 全局统一云占位门禁（`FILE_ATTRIBUTE_OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS` + `CfGetPlaceholderStateFromAttributeTag`），OneDrive 零意外召回。
   - Junction/Symlink 默认登记后停止；显式跟随时按 `(Volume, FileId128)` 去重并设深度与条目预算。
   - 同 `origin_url` 多副本与幽灵仅建 `project_edges(decision='candidate')`，绝不强行合并。
2. **三版本号防撕裂**：`PRAGMA user_version`、`meta.db_revision`、`triage.user_revision` 乐观锁 CAS。
3. **跨进程互斥**：`scan_leases` 30s 租约 + 5s 续租 + 每个扫描写事务内重验 `(owner, scan_id, epoch, until_s)`；`LockFileEx` 跨进程配额锁。
4. **6 组必过回归夹具**：同 URL 双 Clone + 已删 Worktree；Bare + Linked Worktree + Submodule；大小写兄弟目录 + NTFS Junction 环；持续写入活 SQLite WAL；pnpm 外部硬链接 + 稀疏文件 + 模拟离线占位符；GUI/CLI 并发修改 Triage + 取消扫描 + 发布后杀进程对账。

---

## 4. 四阶段实施路线

- **Phase 1**：Workspace + `0001_init.sql` + `scan_leases` + Win32 身份/云门禁 + 四源只读采集 + 实体解析器 + `atlas-cli scan --json`。
- **Phase 2**：受控 Git 异步调度 actor + `LockFileEx` 槽位 + 分支三态诊断 + 选区级 `FileId128` 硬链接体积结算 + 5 项红灯 `ActionPlan`。
- **Phase 3**：`ProjectDigest`（MD/JSON）+ 干净 ZIP（SHA-256 重开验真）+ 仓外 `git bundle`（空 bare 仓 `verify + fsck`）+ 崩溃对账 + `skills/project-atlas/SKILL.md` → **触发 `codex exec -m gpt-6.2-astra` 后端对抗式评审与返工**。
- **Phase 4**：`atlas-desktop`（11 Commands + Channel + 500ms 跨进程同步）+ React 19 高密度三栏工作台。
