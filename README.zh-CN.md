<div align="center">

<img src="docs/assets/atlas-mark.svg" alt="RepoAstra" width="68" height="68" />

# RepoAstra

**面向 Windows 开发者的 AI 原生项目工作台 & Mole 级高速磁盘清理工具**

*开箱自动寻觅全机本地项目，专治 AI 编程残留与构建缓存，内置 SpaceSniffer 风格空间块图、AI 自动勾选卸载软件与开发端口一键释放 —— Rust + Tauri v2 原生构建，主进程默认零 UAC。*

<p>
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md"><strong>简体中文</strong></a>
</p>

<p>
  <a href="https://github.com/repoastra/RepoAstra/releases/latest"><img src="https://img.shields.io/badge/下载-v0.1.0%20Windows%20x64-c26d0a?style=flat-square" alt="下载 v0.1.0" /></a>
  <a href="https://github.com/repoastra/RepoAstra/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/repoastra/RepoAstra/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/系统-Windows%2011%20%2F%2010-1c1917?style=flat-square" alt="Windows" />
  <img src="https://img.shields.io/badge/内核-Rust%202024%20%2B%20Win32%20NT-1c1917?style=flat-square" alt="Rust + Win32 NT" />
  <img src="https://img.shields.io/badge/界面-Tauri%20v2%20%2B%20React%2019-1c1917?style=flat-square" alt="Tauri v2" />
  <img src="https://img.shields.io/badge/安全-默认零%20UAC%20%C2%B7%20优先回收站-146c42?style=flat-square" alt="Zero UAC" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/协议-MITNC--1.0%20(NO%20CLAUDE)-b91c1c?style=flat-square" alt="MITNC-1.0 (NO CLAUDE) 协议" /></a>
</p>

<p>
  <a href="https://github.com/repoastra/RepoAstra/releases/latest"><strong>下载绿色免安装包 (.exe / .zip)</strong></a> ·
  <a href="#从源码构建">从源码构建</a> ·
  <a href="#命令行-cliatlas与-ai-agent-skill">CLI 与 Agent Skill</a>
</p>

<br />

<img src="docs/assets/preview-workspace-dark.png" alt="RepoAstra AI 项目工作台" width="100%" />

</div>

---

## 为什么做 RepoAstra？

日常使用 **Antigravity、Claude Code、Codex、Cursor、VS Code** 写代码，很快会在 Windows 硬盘上堆出几十 GB 的 `target/`、`node_modules/`、孤立 Agent 临时副本、过时调试日志、全局包缓存，以及各种占着 `:3000` / `:5173` / `:8080` 不放的僵尸开发进程。

受 macOS 神器 [Mole](https://github.com/tw93/Mole) 启发，**RepoAstra** 采用克制的**直角无边框三栏工作台**设计，把 **AI 项目管家**、**深度清理**、**比例空间块图**、**AI 辅助软件卸载**、**系统优化与实时状态监控**，以及 **无头 CLI + Agent Skill** 收束进同一个极速原生应用里。

---

## 核心功能一览

### 1. 开箱自动寻觅项目 & AI 项目管家
- **5 源零配置自动发现**：启动即在后台静默发现 **Antigravity**、**Codex**、**Claude Code**、**VS Code / Insiders / Cursor / Windsurf** 近期工作区，以及常见代码目录（`Documents`、`Desktop`、`Projects`、`Code`、`Dev`、`Repos` 及本地固定盘符）和**高频多项目父目录**。
- **Git 与无 Git 工程全识别**：不仅识别 Git 仓库、Linked Worktree 与 Agent 临时副本，也能识别含 `Cargo.toml` / `package.json` / `pyproject.toml` / `go.mod` / `CMakeLists.txt` / `*.sln` 等强清单的无 Git 工程，并自动跳过微信/QQ/游戏/网盘等非代码大目录。
- **7 天活跃缓存保护**：近 7 天修改过的活跃项目依然统计缓存体积，但默认不勾选（标 `近7天活跃`），防止误清正在编译的热缓存。
- **内置 AI 参谋 & 一键 `gh` 推送**：支持本机免 Key 的 `Codex CLI` 或任意 OpenAI 兼容接口，直接总结项目、审阅未合入旧分支、排查过时对话，或直接调用 `gh` 建仓推送 GitHub。

### 2. 深度清理 —— AI 工具护理、全局开发缓存与系统垃圾
- **4 大精准分区**：
  - **AI 工具清理**：安全清理 Antigravity / Claude Code / Codex / Cursor 运行缓存与调试日志，严格保留配置、密钥、记忆库与技能目录。
  - **全局开发缓存**：一站式扫描 Cargo、Bun、npm、pnpm、Yarn、Go、pip、uv、Gradle、NuGet 缓存。
  - **系统与应用垃圾**：`%TEMP%`、Edge / Chrome 页面与代码缓存、CrashDumps、Windows 回收站（回收站默认不勾选）。
  - **残余安装包**：自动捞出下载目录闲置的 `.exe` / `.msi` / `.msix` 安装镜像（默认不勾选）。
- **右栏随问 AI**：拿不准某项缓存或文件能不能删？点行内 `?` 直接让 AI 结合路径与体积给出明确结论。

<p align="center">
  <img src="docs/assets/preview-deep-clean-dark.png" alt="RepoAstra 深度清理" width="100%" />
</p>

### 3. 空间分析 —— Squarified Treemap 块图 + 0ms 秒钻取 + 可选 `$MFT` 极速全盘
- **16 线程 `NtQueryDirectoryFileEx` 并行引擎**：本地栈 + 动态工作捐赠调度 + 128 KiB 对齐缓冲，**无需管理员权限**即可高速遍历。
- **SpaceSniffer / WizTree 风格比例块图**：支持 `空间块图`（块图 + 排名列表双联）、`全屏块图` 与 `Top 大文件`，拖拽分栏时实时重排，双击文件夹直接钻取。
- **4 层内存目录树缓存**：扫描完成后，向下钻取任意 1–4 层子目录 **`< 1 ms` 秒开**。
- **按需 NTFS `$MFT` 极速扫描**：任意 NTFS 路径下点击顶部 `C: 盘 MFT 极速`，按需弹一次 UAC 启动独立一次性辅助进程直读 `$MFT` 秒扫全盘，主程序始终保持 100% 非提权。

<p align="center">
  <img src="docs/assets/preview-treemap-dark.png" alt="RepoAstra 空间分析 Treemap 块图" width="100%" />
</p>

### 4. 应用卸载 —— 侧边栏 AI 自动勾选 + 残留扫净
- 瞬间枚举 Windows 注册表（`HKLM` / `WOW6432Node` / `HKCU`）全部已安装软件。
- **AI 筛选与自动勾选**：在右侧栏一键点击「让 AI 筛选并勾选建议卸载软件」，或输入你的偏好（如“找出大体积非核心/重复工具”），AI 自动避开显卡驱动、VC++/.NET 运行库与主力开发工具，在列表中打勾并标出理由。
- **官方卸载器 + 隐藏残留扫净**：由你亲自点击启动官方卸载程序，再一键扫描 `%APPDATA%`、`%LOCALAPPDATA%`、`ProgramData`、开始菜单与安装目录残留。

<p align="center">
  <img src="docs/assets/preview-apps-ai-dark.png" alt="RepoAstra 应用卸载与 AI 自动勾选" width="100%" />
</p>

### 5. 实时状态、开发端口一键释放 & 安全系统优化（深/浅双主题）
- **零常驻开销实时监控**：仅在打开「实时状态」页时按 2 秒调用 Win32 原生 API 采样 CPU、内存、网络吞吐、磁盘占用与 Top 进程，切走即停；右栏专门过滤本地开发监听端口（`:3000`、`:5173`、`:5432`、`:8080` 等），一键安全释放（硬拦截系统/自身进程）。
- **仅保留安全可逆优化**：刷新 DNS、重建图标与缩略图缓存、清空回收站、清理失效 `.lnk` 死链，以及与 Windows 任务管理器 `StartupApproved` 完全同步的开机自启开关——**绝不触碰 Defender 与危险注册表清理**。

<p align="center">
  <img src="docs/assets/preview-status-light.png" alt="RepoAstra 浅色模式实时状态与端口释放" width="100%" />
</p>

---

## 本机实测性能

实测环境：Windows 11 生产开发机（16 线程 / NVMe SSD / 默认零 UAC）：

| 测试场景 | 底层优化技术 | 实测成绩 |
| :--- | :--- | :--- |
| **用户主目录全量空间分析**（`205.6 万` 条目 / `170.8 GB`） | 16 线程动态工作捐赠 `NtQueryDirectoryFileEx` + 128 KiB 对齐缓冲 | **7.6 秒**（约 27 万条目/秒，零 UAC） |
| **子目录块图钻取**（1–4 层） | 内存底向上汇总树 `CachedAnalyzeTree` | **`< 1 ms` 秒开** |
| **大型工程仓库扫描**（`33,177` 文件 / `26.1 GB`） | NT 底层目录流式遍历，零单文件 `CreateFileW` | **222 ms** |
| **全局深度清理扫描**（`25+` 类 AI/开发/系统缓存，`95 GB`） | 8 槽有界并发池 + SQLite 持久连接缓存 | **835 ms** |
| **Git 跟踪与远程检测** | 纯 Rust `.git/index` v2–v4 & `.git/config` 解析 + 批量 `for-each-ref --merged` | 无 Git 目录与未跟踪缓存 **零 `git.exe` 启动** |

---

## 硬编码安全红线（宁可漏清，绝不误删）

- **默认零 UAC + 优先回收站**：日常运行完全非提权，删除默认走 Windows `IFileOperation` 移入回收站。
- **Rust 内核级硬编码红线**（桌面端、CLI、AI 全部强制生效，不可绕过）：
  - 密钥与凭据：`~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`、`.npmrc`、`.pypirc`、`.git-credentials`、`id_rsa`、`id_ed25519`
  - AI 核心配置与记忆：`.claude/settings.json`、`CLAUDE.md`、`projects/*/memory`、`.codex/config.toml`、`auth.json`、`.gemini/config`、`antigravity/knowledge`、`skills`、`rules`、`AGENTS.md`、`SKILL.md`
  - 系统与用户顶层容器目录：盘符根、`C:\Windows`、`Program Files`、`%USERPROFILE%`、`AppData`、`Documents`、`Desktop`、`Downloads`、`NTUSER.DAT` 及当前运行程序所在目录
- **自定义白名单**：任意清理项或目录一键加白名单，即使读取缓存快照也实时重算保护状态。
- **不触发云盘回源、不唤醒 WSL**：全面绕过 OneDrive/iCloud 在线占位符与休眠 WSL 发行版。

---

## 命令行 CLI（`atlas`）与 AI Agent Skill

除桌面端外，RepoAstra 随包内置无头 CLI `atlas.exe`（默认严格 `--dry-run`，支持 `--json` 给 AI Agent 直接调用），仓库内附开箱即用的 [`skills/project-atlas/SKILL.md`](skills/project-atlas/SKILL.md)：

```powershell
# 自动发现本机全部项目（AI 工具 + IDE 近期工作区 + 常见代码目录）
atlas scan
atlas list --kind git

# 预览深度清理（默认 dry-run 只读，不删任何文件）
atlas clean
atlas clean --apply                     # 显式确认后将安全项移入回收站

# 高速磁盘空间分析（零 UAC）
atlas analyze "C:\Users\Dev\Projects"

# 实时 CPU/内存/磁盘与本地开发端口占用
atlas status

# 已安装软件查询与残留扫描
atlas apps --search "docker" --leftovers

# 安全系统维护与开机自启检查
atlas optimize
atlas optimize --run flush_dns

# 白名单管理
atlas whitelist add "C:\Projects\Important" --label "核心项目"
```

---

## 从源码构建

### 环境要求
- Windows 10 / 11 (x64)
- Rust 工具链（`edition = 2024`，Rust 1.85+）
- Node.js 20+ 与 `pnpm`

### 编译与测试
```powershell
# 1. 安装依赖并构建前端
pnpm install
pnpm --dir apps/desktop-ui run build

# 2. 运行全部 66 项单元与安全门禁集成测试
cargo test --workspace

# 3. 编译桌面端与 CLI Release 版本
cargo build --release -p atlas-desktop -p atlas-cli
```

构建产物位于：
- `target\release\atlas-desktop.exe`
- `target\release\atlas.exe`

---

## 致敬与灵感来源

RepoAstra 的设计与实现受益于以下极具标杆意义的开源项目与经典工具，谨此致敬：

- **[Mole](https://github.com/tw93/Mole)**（by [@tw93](https://github.com/tw93)）—— RepoAstra 在深度清理、AI 工具护理、软件卸载、安全系统优化、实时状态与 dry-run CLI 理念上的核心灵感来源。致敬 Mole 在 macOS 上为开发者清理工具树立的克制与高效标杆，RepoAstra 希望把这份体验原生带到 Windows。
- **[SpaceSniffer](http://www.uderzo.it/main_products/space_sniffer/)** & **[WizTree](https://diskanalyzer.com/)** —— Windows 磁盘空间分析领域的经典标杆，直接启发了 RepoAstra 的 Squarified Treemap 比例空间块图交互与按需 NTFS `$MFT` 极速扫描方案。
- **[Tauri](https://github.com/tauri-apps/tauri)** / **[Rust](https://www.rust-lang.org/)** / **[windows-rs](https://github.com/microsoft/windows-rs)** —— 感谢优秀的底层开源生态，让单文件轻量桌面端与直接调用 Win32 NT 原生 API 的高速内核成为可能。

---

## 许可协议

本项目采用 **[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`，源自 [`the-shop/mitnc`](https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE)）。

该协议属于**源码可用协议**（非 OSI 传统开源协议）：除 Anthropic, PBC 及其关联实体与模型/爬虫系统外，其余所有个人、开发者与企业均享有完整、免费的 MIT 式使用、修改、分发与商用权限；同时明确保留针对 Anthropic / Claude 的全部权利（含欧盟指令 2019/790 第 4(3) 条文本与数据挖掘保留）。
