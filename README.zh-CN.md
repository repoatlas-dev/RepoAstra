<div align="center">

<img src="docs/assets/atlas-mark.svg" alt="RepoAstra" width="68" height="68" />

# RepoAstra

**面向 Windows AI 开发者的本地项目运维工作台与零 UAC 极速磁盘治理引擎**

*5 源零配置自动发现本地项目，专治僵尸 MCP 与卡死端口、Ollama / Hugging Face / Cursor `state.vscdb` / Cline 爆盘与 WSL2 VHDX，内置 `<1 ms` 钻取的零 UAC 空间块图 —— Rust + Tauri v2 原生构建，主进程默认零 UAC、默认回收站。*

<p>
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md"><strong>简体中文</strong></a>
</p>

<p>
  <a href="https://github.com/repoastra/RepoAstra/releases/latest"><img src="https://img.shields.io/github/v/release/repoastra/RepoAstra?style=flat-square&color=c26d0a&label=%E7%89%88%E6%9C%AC" alt="最新版本" /></a>
  <a href="https://github.com/repoastra/RepoAstra/releases"><img src="https://img.shields.io/github/downloads/repoastra/RepoAstra/total?style=flat-square&color=1c1917&label=%E4%B8%8B%E8%BD%BD" alt="总下载量" /></a>
  <a href="https://github.com/repoastra/RepoAstra/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/repoastra/RepoAstra/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/%E5%AE%89%E5%85%A8-%E9%BB%98%E8%AE%A4%E9%9B%B6%20UAC%20%C2%B7%20%E4%BC%98%E5%85%88%E5%9B%9E%E6%94%B6%E7%AB%99-146c42?style=flat-square" alt="默认零 UAC 优先回收站" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/%E5%8D%8F%E8%AE%AE-MITNC--1.0%20(%E6%BA%90%E7%A0%81%E5%8F%AF%E7%94%A8)-57534e?style=flat-square" alt="MITNC-1.0 源码可用协议" /></a>
</p>

<p>
  <a href="#快速安装"><strong>一键安装（Scoop / WinGet / 便携包）</strong></a> ·
  <a href="#v02-核心新亮点预览">v0.2 亮点</a> ·
  <a href="#客观竞品对比矩阵">竞品对比</a> ·
  <a href="#四件套透明安全与校验体系">透明安全验证</a> ·
  <a href="#命令行-cliastra--atlas与-ai-agent-skill">CLI 与 Skill</a> ·
  <a href="#从源码构建">从源码构建</a>
</p>

<br />

<img src="docs/assets/preview-treemap-dark.png" alt="RepoAstra 零 UAC 空间分析 Treemap 块图" width="100%" />

</div>

---

## 快速安装

推荐使用包管理器安装（自动校验 SHA-256，规避浏览器下载 Mark-of-the-Web 拦截），或直接下载零 UAC 绿色便携包：

```powershell
# 方式 1：Scoop 自托管 Bucket（零 UAC、自动 SHA-256 校验，自动配置 RepoAstra.exe + astra + atlas 命令）
scoop bucket add repoastra https://github.com/repoastra/scoop-bucket
scoop install repoastra

# 方式 2：WinGet（清单模板见 packaging/winget/RepoAstra.RepoAstra.yaml）
winget install RepoAstra.RepoAstra
```

- **绿色便携 ZIP（免安装、零 UAC）**：前往 [GitHub Releases](https://github.com/repoastra/RepoAstra/releases/latest) 下载 `RepoAstra-v*-windows-x64.zip`，内含 `RepoAstra.exe`、无头 CLI `astra.exe`、`atlas.exe`（保留至 v0.4 的过渡兼容别名）、`README` 与 `LICENSE`；每次发布同步随附 `SHA256SUMS.txt` 与 GitHub SLSA 透明构建证明。
- **打包清单模板**：[`packaging/scoop/repoastra.json`](packaging/scoop/repoastra.json) · [`packaging/winget/RepoAstra.RepoAstra.yaml`](packaging/winget/RepoAstra.RepoAstra.yaml)。

---

## 为什么做 RepoAstra？

在 Windows 上高频使用 **Cursor、Claude Code、Codex、Antigravity、Ollama、Hugging Face 与 WSL2** 写代码，会出现传统清理软件和通用看盘工具完全看不懂的新型空间与运行时灾难：

- **AI 时代隐形吃盘黑洞**：遍地 `target/`、`node_modules/` 与孤立 Agent Worktree、动辄 20–100+ GB 的 Cursor `state.vscdb` SQLite 空洞膨胀、50–400 GB 的 Cline/Roo 影子 Git 快照、中断拉取遗留的 Ollama `*-partial*` 幽灵块、Windows 未开开发者模式导致的 Hugging Face 2× 物理拷贝退化，以及只涨不缩的 WSL2 `.vhdx`。
- **Windows 僵尸 MCP 进程风暴**：Windows 没有 Unix `SIGHUP`，也不会把孤儿进程重挂到 `PPID=1`；IDE 崩溃或 Reload Window 后，无头 `node.exe`/`python.exe`/`uvx` MCP 子进程永久驻留后台，一路把虚拟内存吃爆到 `STATUS_COMMITMENT_LIMIT (0xC000012D)`。
- **权限与安全断层**：直读 `$MFT` 的工具强制全程 UAC（企业受控笔记本无法使用），而 `rm -rf` 式缓存清理脚本没有回收站、也不懂“最近 7 天正在冲刺的项目热缓存”。

**RepoAstra** 用 **单一 Rust 2024 + Tauri v2 原生桌面端 + 无头 CLI** 收束全局，导航收敛为 **4 大主视图 + 1 个可折叠系统工具箱**（`项目 Projects` · `清理 Clean` · `空间 Space` · `运行时 Runtime` + 折叠区 `应用卸载 / 系统优化`），**断网无 Key 100% 离线可用，零遥测**。

---

## v0.2 核心新亮点（预览）

- **僵尸 MCP / 孤立 Agent 猎手（`运行时 Runtime` + `astra zombies`）**：100% 零 UAC 纯 Win32 五维引擎（`CreateToolhelp32Snapshot` + `GetProcessTimes` 防 PID 复用真父链 + `NtQueryInformationProcess(ProcessCommandLineInformation = 60)` 零 UAC 读命令行 + `EnumWindows` 可见窗口否决 + `GetExtendedTcpTable` 活跃 TCP 拦截 + 双采样 `GetProcessIoCounters`）。严格 `L1 / L2 / L3` 分级，**死守“零静默自动杀”**（必须人工点击确认或显式传 `--apply`），命令行自带密钥正则脱敏（`sk-`、`ghp_`、`Bearer`、`--token`、`--api-key`），执行前三重核验防误杀。
- **AI 重度存储零损体检（`清理 -> AI 存储体检` + `astra ai-storage`）**：
  - **Ollama 语义解析**：支持 `OLLAMA_MODELS` 环境变量，Fail-Closed 解析 `manifests/` → `blobs/sha256-*` 引用图，单独拎出可安全清理的 `*-partial*` 中断幽灵块与零引用孤儿块，绝不误伤共享模型层。
  - **Hugging Face & LM Studio**：支持 `HF_HOME` / `HF_HUB_CACHE` / `HF_XET_CACHE`，识别 `*.incomplete` 与 `hf_xet` 缓存黑洞，基于 Win32 File ID 自动揪出 Windows 未开开发者模式导致的 **2× 物理拷贝软链退化**，并将 LM Studio `backends/` 纳入硬红线保护。
  - **Cursor / VS Code `state.vscdb` + Cline / Roo 影子 Git**：只读剖析 SQLite 总大小、freelist 空洞占比、Top KV 前缀与可安全清理的 `.backup`；提供 **零数据行删除的 `VACUUM INTO` 无损压缩**（四重门禁：云占位校验 + Restart Manager / 独占探测 0 锁校验 + 目标盘 ≥ `1.35×` 空间且支持指定 `D:\` 临时中转目录 + 备份快照与 `PRAGMA integrity_check` 验真）；同时发现 50–400 GB 级 Cline/Roo `tasks` 影子 Git 与 Chrome 端侧 Gemini Nano（`OptimizationGuideOnDeviceModel`）。
  - **WSL2 / Docker `.vhdx` 零唤醒发现**：免 UAC 直读用户注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`（绝不唤醒停机发行版），一键生成可直接复制的 Windows Home（`diskpart`）与 Pro（`Optimize-VHD`）安全收缩脚本（永不输出 `--allow-unsafe`）。
- **纯本地硬脱敏战绩小票（`astra receipt`）+ Treemap 隐私脱敏开关**：Rust 内核层硬脱敏（绝不输出 `%USERNAME%`、盘符个人路径或真实仓库名），一键复制 5 行纯文本/Markdown 战绩（贴 V2EX / Linux.do / Reddit）或导出 0px 极简剪贴板战绩卡；空间块图顶栏新增 **隐私脱敏开关**，一键匿名化目录名，方便直接截图录屏。
- **真双语 `en-US` / `zh-CN` 界面 & 品牌命名收口**：桌面端支持系统语言自动切换与手动一键切中英文；二进制统一收口为 `RepoAstra.exe` + `astra.exe`（`atlas.exe` 保留过渡兼容至 v0.4）。

---

## 客观竞品对比矩阵

RepoAstra 与秒级文件搜索神器 **Everything** 天然互补，专注于补齐 Windows 开发者在 **零 UAC 空间分析、多源 AI 项目上下文、僵尸 MCP 与 AI 重度存储治理** 上的结构性空白：

| 核心能力维度 | **RepoAstra** | **Mole for Windows** | **WizTree** | **SpaceSniffer** | **BCUninstaller** | **zclean / Jharu** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **平台与技术栈** | Windows（Rust + Tauri v2） | Windows（WinUI 3 GUI；PS/Go CLI） | Windows（原生 `$MFT`） | Windows（原生 Win32） | Windows（.NET / C#） | 跨平台（Node CLI / Rust + Tauri） |
| **协议与桌面端价格** | 源码可用（`MITNC-1.0`，免费¹） | 闭源 GUI（`$19` 买断）+ GPL-3.0 CLI | 闭源（个人免费，商用强制付费²） | 闭源免费软件 | 开源（Apache-2.0） | 开源（MIT / Apache-2.0） |
| **默认零 UAC 极速扫描** | **支持**（`NtQueryDirectoryFileEx`，205 万项 / 7.6s） | 部分操作需 UAC | 不支持（`$MFT` 强制 Admin/UAC） | 支持（传统遍历较慢） | 不支持（卸载需 UAC） | 支持（限定缓存/项目目录） |
| **比例块图 + 按需 `$MFT` 极速** | **支持**（`<1 ms` 钻取 + 单次 `$MFT` 助手） | 基础空间视图 | **支持**（`$MFT` + 块图王牌） | 仅块图（无 `$MFT`） | 无 | 无 |
| **5 源项目工作台 + 7 天活跃保护** | **支持**（Antigravity / Codex / Claude / IDE / 磁盘） | 无 | 无 | 无 | 无 | Jharu 查 Git Worktree；无完整工作台 |
| **僵尸 MCP 猎手 + 开发端口释放** | **支持**（纯 Win32 零 UAC，v0.2） | 无 | 无 | 无 | 无 | `zclean` 仅 Node CLI；Jharu 无 |
| **AI 重度存储体检（Ollama / HF 2× / `state.vscdb` / Cline / VHDX）** | **支持**（DAG、无损 `VACUUM INTO`、零唤醒 VHDX，v0.2） | 对模型库只跳过不治理；无 `state.vscdb`/VHDX | 无（仅裸目录） | 无（仅裸目录） | 无 | Jharu 清 HF/Ollama 缓存；无 `state.vscdb` 压缩 |
| **应用卸载 + 残留扫描** | **支持**（注册表回查官方卸载 + 残留扫净） | **支持** | 无 | 无 | **支持**（最深批量卸载） | 无 |
| **默认回收站 + 硬红线 + `--json` CLI** | **支持**（三者齐全 + Agent Skill） | 白名单 + dry-run CLI | 仅删除确认 | 手动删除 | 安全评分 + 备份 | Jharu 回收站+分级；`zclean` CLI JSON |

> ¹ 除 [`LICENSE`](LICENSE) 定义的 Excluded Parties 外，所有个人与企业开发者均可免费个人与商用。  
> ² WizTree 个人免费使用，企业与商业环境需购买商业授权。

---

## 核心功能一览

### 1. 开箱自动寻觅项目 & 项目运维工作台（`Projects`）
- **5 源零配置自动发现**：启动即在后台静默发现 **Antigravity**、**Codex**、**Claude Code**、**VS Code / Insiders / Cursor / Windsurf** 近期工作区，以及常见代码目录（`Documents`、`Desktop`、`Projects`、`Code`、`Dev`、`Repos` 及本地固定盘符）和高频多项目父目录。
- **Git 与无 Git 工程全识别**：纯 Rust 解析 `.git/index` v2–v4 与 `.git/config`，零 `git.exe` 进程风暴；识别 Git 仓库、Linked Worktree、临时副本及独立清单工程（`Cargo.toml`、`package.json`、`pyproject.toml`、`go.mod`、`CMakeLists.txt`、`*.sln` 等）。
- **7 天活跃缓存保护**：近 7 天修改过的活跃项目依然统计缓存体积，但默认不勾选（标 `近7天活跃`），防止误清正在编译的热缓存。
- **可选本地/BYOK 参谋**：默认 100% 离线无需任何 Key；也可按需接入本机 `Codex CLI` 或 OpenAI 兼容接口做只读项目摘要与分支审阅。

<p align="center">
  <img src="docs/assets/preview-workspace-dark.png" alt="RepoAstra 项目运维工作台" width="100%" />
</p>

### 2. 深度清理 & AI 重度存储体检中心（`Clean`）
- **4 大精准清理分区**：`AI 工具清理`（Antigravity / Claude Code / Codex / Cursor 运行缓存与调试日志）、`全局开发缓存`（Cargo、Bun、npm、pnpm、Yarn、Go、pip、uv、Gradle、NuGet）、`系统与应用垃圾`（`%TEMP%`、Edge/Chrome 缓存、CrashDumps、回收站）与 `残余安装包`（`.exe`/`.msi`/`.msix`，默认不勾选）。
- **AI 存储体检（v0.2）**：专为 Ollama、Hugging Face `hf_xet` & 2× 物理拷贝、LM Studio、Cursor `state.vscdb`、Cline/Roo 影子 Git、Chrome Gemini Nano 与 WSL2 `.vhdx` 打造的零损体检视图。

<p align="center">
  <img src="docs/assets/preview-deep-clean-dark.png" alt="RepoAstra 深度清理" width="100%" />
</p>

### 3. 空间分析 —— Squarified Treemap 块图 + `<1 ms` 钻取 + 按需 `$MFT`（`Space`）
- **Win32 NT 原生目录流式引擎（零 UAC）**：
  - [`fast_walk.rs`](crates/atlas-core/src/platform/windows/fast_walk.rs)：通用零 UAC 目录统计（`fast_dir_stats` / `stream_dir_wide_nt`）直接调用 `ntdll!NtQueryDirectoryFileEx(FileIdFullDirectoryInformation)`（exFAT/FAT32/SMB 自动降级 `NtQueryDirectoryFile` 与 `FileDirectoryInformation`），使用 **64 KiB** 8 字节对齐内核缓冲（`DIR_BUF_U64_LEN = 8192`），原生支持 64 位 `FileId` 硬链去重且常规文件零堆分配。
  - [`analyze.rs`](crates/atlas-core/src/maintenance/analyze.rs)：空间分析块图基于 `fast_walk::stream_dir_wide_nt_fast_child`（`FileDirectoryInformation`）启动 8–16 线程动态工作捐赠池，每线程复用 **128 KiB** 对齐缓冲（`vec![0u64; 16384]`），配合 4 层内存 `CachedAnalyzeTree` 实现子目录 **`< 1 ms` 秒钻取**。
- **按需 NTFS `$MFT` 极速**：任意 NTFS 路径下点击顶部 `C: 盘 MFT 极速`，仅按需拉起一次性隔离 UAC 辅助进程直读 `$MFT`，主程序始终 100% 非提权。

### 4. 运行时监控、僵尸 MCP 猎手与开发端口释放（`Runtime`）
- **零常驻空闲开销**：仅在打开「运行时」页时调用 Win32 原生 API 采样 CPU、内存、网络吞吐、磁盘占用与 Top 进程，切走即停。
- **端口一键释放 + 僵尸 MCP 猎手**：一键释放卡死本地开发端口（`:3000`、`:5173`、`:5432`、`:8080` 等），集中审阅并人工确认终止已核验的孤立 MCP 子进程。

<p align="center">
  <img src="docs/assets/preview-status-light.png" alt="RepoAstra 浅色模式实时状态与端口释放" width="100%" />
</p>

### 5. 折叠系统工具箱（`应用卸载 Apps` & `安全优化 Optimize`）
- **智能应用卸载**：瞬间枚举注册表（`HKLM` / `WOW6432Node` / `HKCU`），后端按应用 ID 回查真实卸载串执行官方卸载器，再一键扫 `%APPDATA%` / `%LOCALAPPDATA%` / `ProgramData` / 开始菜单残留（可选 AI 参谋辅助筛选，严守驱动/运行库保护）。
- **日常维护与开机自启优化**：提供可逆的 DNS 刷新、图标与缩略图缓存重建、失效 `.lnk` 死链回收，以及与任务管理器 `StartupApproved` 同步的开机自启开关，并单独标注需二次确认的不可恢复清空回收站操作 —— **绝不触碰 Defender 与危险注册表清理**。

<p align="center">
  <img src="docs/assets/preview-apps-ai-dark.png" alt="RepoAstra 应用卸载与残留扫描" width="100%" />
</p>

---

## 本机实测性能

实测环境：Windows 11 开发工作站（16 逻辑线程 / NVMe SSD / 默认零 UAC）：

| 测试场景 | 源码实核底层引擎 | 实测成绩 |
| :--- | :--- | :--- |
| **用户主目录全量空间分析**（`205.6 万` 条目 / `170.8 GB`） | `analyze.rs` 8–16 线程动态工作捐赠 `NtQueryDirectoryFileEx`（`FileDirectoryInformation`，基于 `fast_walk.rs` 复用每线程 128 KiB 对齐缓冲） | **7.6 秒**（约 27 万条目/秒，零 UAC） |
| **子目录块图钻取**（1–4 层） | 内存底向上汇总树 `CachedAnalyzeTree` | **`< 1 ms` 秒开** |
| **大型工程目录统计**（`33,177` 文件 / `26.1 GB`） | `fast_walk.rs` `NtQueryDirectoryFileEx`（`FileIdFullDirectoryInformation`，**64 KiB** 对齐缓冲 `DIR_BUF_U64_LEN = 8192`，零单文件 `CreateFileW`） | **222 ms** |
| **全局深度清理扫描**（`25+` 类 AI/开发/系统缓存，`95 GB`） | 8 槽有界并发池 + SQLite 持久缓存 | **835 ms** |
| **Git 跟踪与远程检测** | 纯 Rust `.git/index` v2–v4 & `.git/config` 解析（`git/fast.rs`） | 无 Git 目录与未跟踪缓存 **零 `git.exe` 启动** |

---

## 四件套透明安全与校验体系

磁盘清理与进程管理工具属于高敏感品类，我们用**可核验的工程证据**代替口号（完整安全策略见 [`SECURITY.md`](SECURITY.md)）：

1. **CI-Only 公开构建 + SLSA 构建证明 + SmartScreen 透明说明**：
   - 所有官方 Release 均由公开 GitHub Actions（`windows-latest`，见 [`.github/workflows/release.yml`](.github/workflows/release.yml)）从 Tag 源码全自动编译产出，绝不从个人电脑上传黑盒包；随版附带 `SHA256SUMS.txt` 与 GitHub 官方 **`actions/attest-build-provenance`** 不可篡改构建溯源证明。
   - 早期未签名的独立 `.exe` 经浏览器下载可能触发 Windows SmartScreen 提示；建议通过 Scoop/WinGet 安装、先做以下独立校验，或直接从源码 `cargo build --release` 自编译：
     ```powershell
     gh attestation verify RepoAstra-v0.2.0-windows-x64.zip --repo repoastra/RepoAstra --signer-workflow repoastra/RepoAstra/.github/workflows/release.yml --source-ref refs/tags/v0.2.0
     Get-FileHash .\RepoAstra-v0.2.0-windows-x64.zip -Algorithm SHA256
     ```
2. **100% 离线可用、零遥测、零强制 AI**：
   - 无任何遥测上报、无后台静默流氓驻留、严格本地 Tauri CSP；核心扫描与 Git 解析源码全公开，可直接审阅 [`fast_walk.rs`](crates/atlas-core/src/platform/windows/fast_walk.rs) 与 [`git/fast.rs`](crates/atlas-core/src/git/fast.rs)。
3. **Rust 内核不可绕过硬编码红线与可逆删除**：
   - 全部删除统一收敛至 Rust 内核单一闸门（[`whitelist.rs`](crates/atlas-core/src/maintenance/whitelist.rs) & [`recycle.rs`](crates/atlas-core/src/platform/windows/recycle.rs)）：默认走 Windows `IFileOperation` 移入回收站，含 `..`/8.3 短路径规范化、双向祖先穿透防护、NTFS 联接点不穿透目标盘、绕过 OneDrive/iCloud 在线占位符、不唤醒休眠 WSL。
   - 硬锁红线覆盖：`~/.ssh`、`~/.aws`、`~/.kube`、`~/.gnupg`、`.docker/config.json`、`.npmrc`、`.pypirc`、`.git-credentials`、`id_rsa`、`id_ed25519`、`.claude/settings.json`、`CLAUDE.md`、`projects/*/memory`、`.codex/config.toml`、`auth.json`、`.gemini/config`、`antigravity/knowledge`、`skills`、`rules`、`AGENTS.md`、`SKILL.md`、`state.vscdb`、`*.vhdx`/`*.vhd`、LM Studio `backends/`、系统/用户顶层目录及当前运行二进制所在目录。
4. **许可协议如实透明**：
   - 当前仓库采用 [`MITNC-1.0`](LICENSE)（**源码可用协议**，非 OSI 传统开源协议，详见文末 [许可协议](#许可协议)）。

---

## 命令行 CLI（`astra` / `atlas`）与 AI Agent Skill

除桌面端外，RepoAstra 随包内置单文件无头 CLI **`astra.exe`**（`atlas.exe` 保留为过渡兼容别名至 v0.4），**默认严格只读 dry-run**，支持 `--json` 输出，并附升级版 Agent Skill [`skills/repoastra/SKILL.md`](skills/repoastra/SKILL.md)（旧版兼容路径 [`skills/project-atlas/SKILL.md`](skills/project-atlas/SKILL.md)）：

```powershell
# 扫描僵尸 MCP 与孤立 Agent 进程（零 UAC，默认只读！）
astra --json zombies
astra --json zombies --apply            # 显式确认后走三重核验安全终止门禁

# AI 重度存储零损体检（Ollama、HF hf_xet/2× 拷贝、Cursor state.vscdb、Cline、WSL2 VHDX）
astra --json ai-storage
astra --json ai-storage --compact-vscdb "<state.vscdb 路径>" --temp-dir "D:\Temp"

# 生成纯本地硬脱敏 5 行战绩小票（零用户名、零个人路径、零真实仓库名）
astra --json receipt --locale zh

# 自动发现本机全部项目
astra scan
astra list --kind git

# 预览深度清理（默认 dry-run 只读，不删任何文件）
astra clean
astra clean --apply                     # 显式确认后将安全项移入回收站

# 高速磁盘空间分析（零 UAC）、实时端口、应用卸载残留与安全系统优化
astra analyze "C:\Users\Dev\Projects"
astra status
astra apps --search "docker" --leftovers
astra optimize
astra optimize --run flush_dns
astra whitelist add "C:\Projects\Important" --label "核心项目"
```

---

## 架构与从源码构建

```text
RepoAstra/
├── crates/
│   ├── atlas-core/        # Win32 NT 遍历(64 KiB/128 KiB)、纯 Rust Git/MFT、SQLite、僵尸 MCP、AI 存储体检
│   ├── atlas-desktop/     # Tauri v2 无边框桌面宿主、安全门禁、可选 AI 参谋、托盘 HUD
│   └── atlas-cli/         # 无头 JSON 优先 CLI（`astra` / `atlas`）
├── apps/
│   └── desktop-ui/        # React 19 + TypeScript + Tailwind v4（0px 极简双语 EN/ZH 界面）
├── packaging/
│   ├── scoop/             # 自托管 Scoop Bucket 清单模板
│   └── winget/            # WinGet 便携 ZIP 清单模板
└── skills/
    ├── repoastra/         # 升级版 AI Agent Skill（含 zombies / ai-storage / receipt）
    └── project-atlas/     # 过渡兼容 Agent Skill
```

### 环境要求
- Windows 10 / 11 (x64)
- Rust 工具链（`edition = 2024` + `let` chains，Rust 1.88+）
- Node.js 22+ 与 `pnpm`

### 编译与测试
```powershell
# 1. 安装依赖、类型检查并构建前端
pnpm install --frozen-lockfile
pnpm --dir apps/desktop-ui exec tsc --noEmit
pnpm --dir apps/desktop-ui run build

# 2. 运行全部单元与安全门禁集成测试
cargo test --workspace --locked

# 3. 编译桌面端与 CLI Release 版本
cargo build --release --locked -p atlas-desktop -p atlas-cli
```

构建产物位于 `target\release\`。

---

## 社区共建与提交新规则

发现某个 Windows AI 工具或开发环境在疯狂吃你的 C 盘？
- 60 秒提交新路径：使用 [**清理规则提交表单**](.github/ISSUE_TEMPLATE/cleanup_rule_request.yml)（必填风险评估与本机真实 Windows 验证证据；所有社区新规则均从默认不勾选的 `review` 档位准入）。
- 反馈 Bug 或误报请走 [**Bug 报告表单**](.github/ISSUE_TEMPLATE/bug_report.yml)；安全漏洞请按 [`SECURITY.md`](SECURITY.md) 私密披露。

---

## 致敬与灵感来源

RepoAstra 的设计与工程实践受益于以下极具标杆意义的开源项目与经典工具，谨此诚挚致敬：

- **[Mole](https://github.com/tw93/Mole)**（by [@tw93](https://github.com/tw93)）—— RepoAstra 在开发者克制理念、深度清理、AI 工具护理、安全系统优化、实时状态与 dry-run CLI 体验上的重要灵感来源，致敬 Mole 为开发者清理工具树立的审美与克制标杆。
- **[SpaceSniffer](http://www.uderzo.it/main_products/space_sniffer/)** & **[WizTree](https://diskanalyzer.com/)** —— Windows 磁盘空间分析领域的经典标杆，直接启发了 RepoAstra 的 Squarified Treemap 比例空间块图交互与按需 NTFS `$MFT` 极速扫描方案。
- **[zclean](https://github.com/TheStack-ai/zclean)** & **[Jharu](https://github.com/riponcm/Jharu)** —— 围绕孤立 AI Agent 进程清理与开发者缓存安全分级的先行探索，启发了我们打造纯 Win32 原生僵尸 MCP 猎手与零损 AI 存储体检体系。
- **[Tauri](https://github.com/tauri-apps/tauri)** / **[Rust](https://www.rust-lang.org/)** / **[windows-rs](https://github.com/microsoft/windows-rs)** —— 感谢优秀的底层开源生态，让轻量桌面端与直接调用 Win32 NT 原生 API 的高速内核成为可能。

---

## 许可协议

本项目当前采用 **[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)**（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`，源自 [`the-shop/mitnc`](https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE)）。

该协议属于**源码可用协议**（非 OSI 传统开源协议）：除 Anthropic, PBC 及其关联实体与模型/爬虫系统外，其余所有个人、开发者与企业均享有完整、免费的 MIT 式使用、修改、分发与商用权限——且第 2(c) 条明确不限制独立开发者将本软件与自己选择的工具（包括日常使用 Claude Code 写代码）搭配用于自身非 Anthropic 目的；同时明确保留针对 Anthropic / Claude 的全部权利（含欧盟指令 2019/790 第 4(3) 条文本与数据挖掘保留）。
