# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v0.0.19` | `第 2.5 层本地双向咽喉海关` | `100% 纯 Rust 单引擎二进制` | `6 个核心日常命令` | `宿主无关` | `本地优先` | [安装与生命周期指南](docs/INSTALL_AND_LIFECYCLE.md) | [钩子协议](docs/HOOK_PROTOCOL.md) | [变更日志](CHANGELOG.md) | [English](README.md) | 简体中文

> **只撤回 AI 改坏的，完整保住你亲手改的（Undo the agent's changes. Keep yours.）**
>
> VesperOS（`v0.0.19`）是面向 AI 编程智能体的 **第 2.5 层本地安全护栏与投机事务运行时（Layer 2.5 本地双向咽喉海关）**，位于 **第 2 层（Claude Code、Cursor、Codex、Antigravity 或通用 JSON 钩子客户端）** 与 **第 3 层（本机操作系统进程、文件系统与模型上下文窗口）** 之间。全系统收敛为单一零网络纯 Rust 可执行文件（`vesper`），本机零运行时依赖：`<= 2.5 ms` `G1`--`G8` 零篡改去程安全钩子、`VTX` 投机能力事务（`vesper tx`）、SHA-256 CAS + 双 FTS5 无损日志折叠与三次连败熔断（`exit 125`），以及 `38` 锁机械置换收据（`vesper rules`）。当智能体一次修改了 `20` 个文件、而你在它跑完后亲手改了其中 `1` 个文件时，`vesper tx undo` 会按字节精确回滚其余 `19` 个无冲突文件，并将存在冲突的那 `1` 个文件完整保留在磁盘上（报告 `UNDONE_PARTIAL_MVCC`）交由人工复核，绝不静默覆盖你的手改代码。

---

## 第 1 步 —— 60 秒安装单个校验二进制（macOS Apple Silicon 与 Linux x86_64）

从 `v0.0.19` Release 下载 `install.sh` 与 `SHA256SUMS.txt`，核验安装脚本摘要后将单个独立可执行文件装入 `~/.local/bin/vesper`（[`scripts/install.sh`](scripts/install.sh) 在解压任何字节前强制执行 SHA-256 校验，1 比特不符即刻中止且零写盘）：

```sh
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.19/install.sh &&
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.19/SHA256SUMS.txt &&
(
  if command -v shasum >/dev/null 2>&1; then
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | shasum -a 256 -c -
  else
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | sha256sum -c -
  fi
) &&
sh install.sh --version v0.0.19 &&
export PATH="$HOME/.local/bin:$PATH" &&
vesper --version && vesper doctor
```

---

## 第 2 步 —— 30 秒在临时目录体验 `19+1` 安全回滚（零业务仓改动）

在 `/tmp/vesper-try` 临时文件夹里完整跑一遍“`20` 个文件 AI 批改 + `1` 个文件人工修改”的冲突安全回滚，不碰你手头任何真实代码仓：

```sh
mkdir -p /tmp/vesper-try && cd /tmp/vesper-try
i=1; while [ "$i" -le 20 ]; do printf 'orig_%02d\n' "$i" > "file_$i.txt"; i=$((i + 1)); done
printf 'agent_rewrite\n' > /tmp/vesper-agent-patch.txt

# 1. 模拟 AI 在 VTX 事务内批量修改全部 20 个文件
vesper tx run --tx-id demo-19p1 -- sh -c 'for f in file_*.txt; do cp /tmp/vesper-agent-patch.txt "$f"; done'

# 2. 模拟你在 AI 跑完后亲手编辑了其中第 1 个文件
printf 'my_human_fix\n' > file_1.txt

# 3. 零写盘预演并执行 19+1 回滚（精确撤回 19 个文件，完整保留 file_1.txt）
vesper tx undo demo-19p1 --dry-run
vesper tx undo demo-19p1
cat file_1.txt && cat file_2.txt

# 4. 按 SHA-256 校验回读原始日志，并查看 38 锁机械规则审计收据
vesper tx read demo-19p1 --verify
vesper tx status --json
vesper rules --workspace .
```

---

## 第 3 步 —— 无损启用、随时停用或干净卸载（零配置覆盖）

一键将 VesperOS 钩子挂载到 **Claude Code**（`~/.claude/settings.json`）与 **Cursor**（`~/.cursor/hooks.json`），随时临时停用或干净卸载。原有的 `mcpServers`、`permissions`、`env` 与第三方钩子 `100%` 原样保留（修改前先在 `~/.vesper/backups/host_configs/` 生成时间戳 `0600` 备份，再以 `0600` 原子替换落盘），卸载时默认保留 `~/.vesper` 审计与撤销历史：

```sh
# 启用 Claude Code 与 Cursor 钩子（遇软链 fail-closed 退出码 2；重复执行严格幂等）
vesper activate

# 临时停用：仅移除 VesperOS 钩子条目，保留用户配置与二进制文件
vesper deactivate

# 干净卸载：先自动停用宿主钩子防编辑器报 command not found，再移除二进制（默认保留 ~/.vesper 历史数据）
vesper uninstall

# 可选彻底清理：移除二进制并显式删除 ~/.vesper 状态目录
vesper uninstall --purge-data
```

离线 `--tarball` 安装与完整生命周期参数说明见 [`docs/INSTALL_AND_LIFECYCLE.md`](docs/INSTALL_AND_LIFECYCLE.md)。

![VesperOS 第 2.5 层双向咽喉海关架构图](docs/architecture-16x9.zh-CN.png)

<details>
<summary>竖版架构图（3:4）</summary>

<p align="center">
  <img src="docs/architecture-3x4.zh-CN.png" alt="VesperOS 第 2.5 层竖版架构图" width="600">
</p>

</details>

---

## 四大支柱日常 CLI（`vesper --help`）

`vesper --help`（及直接运行 `vesper`）仅展示归入 **四大产品支柱的 6 个高频日常命令**；宿主钩子与底层兼容命令（`hook`、`exec`、`page`、`search`、`up`、`card`、`gain`、`top`、`rewind`、`disable`）仍完整保留在单二进制内，可通过 `vesper --help-all` 查看：

| 支柱 | 日常命令 | 实际作用 |
| :--- | :--- | :--- |
| **1. 生命周期（Lifecycle）** | `vesper activate`、`vesper deactivate`、`vesper uninstall` | 对 Claude Code 与 Cursor 配置做非破坏性增量合并或摘除（`0600` 原子写盘 + 修改前 `0600` 备份，遇软链退出码 `2` 拒绝），卸载前先自动摘除钩子并默认保留 `~/.vesper` 数据（除非显式传 `--purge-data`）。 |
| **2. 健康与接管自检（Health & Coverage）** | `vesper doctor` | 校验纯 Rust 单二进制引擎拓扑（`topology: "single-binary"`）、SQLite WAL + 双 FTS5 状态、当前事务隔离后端（`macos_seatbelt` vs `portable_tx_gate`）、`38` 把内置锁及各宿主真实接管范围。 |
| **3. 第 2.5 层事务与回读（Transactions & Recall）** | `vesper tx`（`run`、`read`、`undo`、`status`） | **“只撤回 AI 改坏的，完整保住你亲手改的”**：支持 `L0`（`0` 份磁盘预快照、`0 B` 暂存）与 `L1`（APFS `clonefile(2)` / 跨平台 CoW 暂存、`O(\|Delta\|)` 裁剪撤销环 `DAR = 1.0x`、超 `--max-deletes` 退出码 `70` 自动熔断）、`19+1` MVCC 冲突保护（`UNDONE_PARTIAL_MVCC`、`--dry-run`、冲突 diff 披露、`--verify-cmd` 退出码 `76`、`--depends-on` 退出码 `75`）与 `O(1)` 内存统一 SHA-256 CAS 因果折叠。 |
| **4. 机械置换收据（Mechanical Rules Receipt）** | `vesper rules`（`list`、`scan`、`report`） | 原生展示 `38` 把运行时锁（`28` 把去程锁 + `10` 把回程/驾驶舱锁），对本地 `CLAUDE.md` / `AGENTS.md` / `.cursorrules` 做三桶审计（`COVERED_BY_BUILTIN`、`CODIFIABLE_TO_G8`、`KEEP_AS_PROSE`），严格识别 `unless`/`除非` 等例外保留行并支持导出脱敏 `0600` SVG 勋章。 |

---

## 第 2.5 层纯 Rust 架构与诚实安全边界

- **第 2 层（编程智能体宿主：Claude Code、Codex CLI、Cursor、Antigravity、通用钩子）** = 可插拔宿主层，完整保留宿主原生审批流，`0` MCP Schema 启动税。
- **第 2.5 层（VesperOS —— 纯 Rust 本地双向咽喉海关）**：
  - **去程出境海关（`crates/vesper-guard/`，`<= 2.5 ms` 冷启动）**：覆盖 5 类宿主协议（[docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)）的 `G1`--`G8` 与 `Stop` 确定性安检，严守零命令篡改（`Allow` 产出 `0` 处 `updatedInput` 改写）、拦截 13 个写工具与 PAX/ZIP 解压穿越、NFKC 混淆折叠、提示词单调字节上限与 2 次连撞熔断，以及零代码执行 G8 `PolicyIR` 规则校验。
  - **投机能力事务引擎（`crates/vesper/src/vtx/`）**：在 macOS（`cap_backend = "macos_seatbelt"`）下于工作区外生成临时 `0600` XNU Seatbelt 围栏（工作区内 `0` 隐藏文件残留），阻断 `.env` 数据读取（保留 `stat`/`lstat` 使 `git status` 零误伤）、`.git/hooks` 与 `~/.local/bin` 持久化写入、外网连接及 `localhost:9233` 宿主机 Chrome CDP 端口；在 Linux（`cap_backend = "portable_tx_gate"`）下执行 CoW 暂存与提交后爆炸半径 / `.git/hooks` 回滚门禁，绝不伪造内核隔离声明。
  - **回程入境海关（`crates/vesper-ctx/`）与共享底座（`crates/vesper-core/`、`crates/vesper-hud/`）**：将超长输出（`>= 4 KB` 或 `>= 80` 行）折叠为 `<= 1.4 KB` 高信号切片并落盘统一 SHA-256 CAS（`blobs/sha256/`）与 SQLite WAL 双 FTS5（`porter` + `trigram` RRF `< 2 ms` 召回），严守 4 把无条件透传锁（真实 TTY、二进制 NUL、`--json` 机器输出、用户 `head`/`tail` 管道），连续第 3 次同类失败确定性触发 `exit 125` 熔断，并生成缓存诚实 `0600` SVG 战术卡（未缓存 `1.0x`、缓存读取 `0.10x`）。
- **外置脚本静态边界**：内联 `python -c`、Heredoc、Here-String 与字面管道由 `vesper hook` 静态解析；磁盘外置脚本不在钩子内动态追踪，请在 `.vesper/protected_paths.json` 的 `guarded_script_patterns` 中显式声明，或置于 `vesper tx run` 能力事务中执行。

### 工作区模块与一致性套件

| 模块域 | 目录 | 核心内容 |
| :--- | :--- | :--- |
| **纯 Rust 核心引擎** | `crates/` | 5 个 Crate 组成的零网络 Cargo 工作区（`vesper-core`、`vesper-guard`、`vesper-ctx`、`vesper-hud`、`vesper`），由 [`Cargo.lock`](Cargo.lock) 与 [`deny.toml`](deny.toml) 锁定（`0` 违禁联网/TLS 依赖） |
| **严格一致性套件** | `conformance/` | 7 套纯 ASCII 黑盒测试向量，直接驱动编译后的 `vesper` 二进制执行严格核验（`189/189` 条向量全量通过：`68` 条 `hook_guard`、`30` 条 `pager_exec`、`32` 条 `policy_ir`、`17` 条 `cockpit_http`、`14` 条 `ablate_scoring`、`12` 条 `vtx`、`16` 条 `lifecycle`），入口为 [`conformance/run_oracle.py`](conformance/run_oracle.py) |
| **发版与开发门禁** | `scripts/`、`tests/` | 校验安装器 [`scripts/install.sh`](scripts/install.sh)、确定性打包器 [`scripts/package_release.py`](scripts/package_release.py)、[`scripts/privacy_lint.py`](scripts/privacy_lint.py)、[`scripts/doc_parity_lint.py`](scripts/doc_parity_lint.py)、多核验收器 [`scripts/fast_verify.py`](scripts/fast_verify.py)、离线高清架构图渲染器 [`scripts/render_visual_png.py`](scripts/render_visual_png.py) 及 `tests/` 并行黑盒集成测试集 |

---

## 从源码离线编译与本地门禁验收

```sh
# 1. 离线运行 Rust 单元测试并编译零网络单二进制
cargo test --offline
cargo build --release --offline --bin vesper

# 2. 查看四大支柱日常命令与完整底层兼容命令说明
./target/release/vesper --help
./target/release/vesper --help-all

# 3. 运行 189/189 严格一致性套件与多核 Tier 1 / Tier 2 验收门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B conformance/run_oracle.py --rust-bin ./target/release/vesper
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 1 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/fast_verify.py --tier 2 --json
```

- 单二进制安装、升级与宿主生命周期说明见 [docs/INSTALL_AND_LIFECYCLE.md](docs/INSTALL_AND_LIFECYCLE.md)。
- 无头云沙箱、13 写命令 Shim 拓扑、`v0.0.12` 旧规则迁移及 `audit`/`harden` 指南见 [docs/CLOUD_SANDBOX_SHIM_MIGRATION.zh-CN.md](docs/CLOUD_SANDBOX_SHIM_MIGRATION.zh-CN.md)。
- 客户端无关钩子协议与适配器规范见 [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)。
- 贡献指南与合入门禁见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。
- 基于 Apache-2.0（`Cargo.toml`）与 [MIT](LICENSE) 开源许可发布。
