# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v0.0.17` · `第 2.5 层本地双向咽喉海关` · `SHA-256 校验单文件 Rust 执行档` · `100% Python 标准库控制面` · `宿主无关` · `本地优先` · [安装与生命周期指南](docs/INSTALL_AND_LIFECYCLE.md) · [变更日志](CHANGELOG.md) · [English](README.md) | 简体中文

> **只撤回 AI 改坏的，完整保住你亲手改的（Undo the agent's changes. Keep yours.）**
>
> VesperOS（`v0.0.17`）是面向 AI 编程智能体的 **第 2.5 层本地安全护栏与投机事务运行时（Layer 2.5 本地双向咽喉海关）**，位于 **第 2 层（Claude Code、Cursor、Codex、Antigravity 或通用 JSON 钩子客户端）** 与 **第 3 层（本机操作系统进程、文件系统与模型上下文窗口）** 之间。新手只需下载一个预编译 `vesper` 单二进制可执行文件（本机无需安装 Python、`uv` 或 Rust 编译链），即可直接获得 `<= 2.5 ms` `G1`--`G8` 零篡改去程安全钩子、`VTX` 投机能力事务（`vesper tx`）、SHA-256 CAS + 双 FTS5 无损日志折叠与三次连败熔断（`vesper exec` / `vesper page` / `vesper search`），以及 `38` 锁机械置换收据（`vesper rules`）。当智能体一次修改了 `20` 个文件、而你在它跑完后亲手改了其中 `1` 个文件时，`vesper tx undo` 会按字节精确回滚其余 `19` 个无冲突文件，并将存在冲突的那 `1` 个文件完整保留在磁盘上（报告 `UNDONE_PARTIAL_MVCC`）交由人工复核，绝不静默覆盖你的手改代码。

---

## 第 1 步 —— 60 秒安装单个校验二进制（macOS Apple Silicon 与 Linux x86_64）

从 `v0.0.17` Release 下载 `install.sh` 与 `SHA256SUMS.txt`，核验安装脚本摘要后将单个独立可执行文件装入 `~/.local/bin/vesper`（本机无需 Python 或 Rust 工具链；[`install.sh`](scripts/install.sh) 在解压任何字节前强制执行 SHA-256 校验，1 比特不符即刻中止且零写盘）：

```sh
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.17/install.sh &&
curl -fsSLO https://github.com/vanceship/vesper-os/releases/download/v0.0.17/SHA256SUMS.txt &&
(
  if command -v shasum >/dev/null 2>&1; then
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | shasum -a 256 -c -
  else
    grep -E '^[0-9a-fA-F]{64} [ *]install[.]sh$' SHA256SUMS.txt | sha256sum -c -
  fi
) &&
sh install.sh --version v0.0.17 &&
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
vesper exec --force-fold -- sh -c 'i=1; while [ "$i" -le 90 ]; do echo "build_line_$i"; i=$((i + 1)); done'
vesper page <PAGE_ID> --lines 1:20 --verify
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

## 核心工作流（`v0.0.17`）

直接执行 `vesper` 会输出零写入战术状态卡（已检测本地 CLI、静态启动规则字节数与拦截/节省统计）。`vesper --help` 将常用命令收口为清晰工作流（安装 Python 控制面后可通过 `vesper --help-all` 查看全部 70+ 底层命令）：

| 编号 | 工作流 | 核心命令 | 实际作用 |
| :--- | :--- | :--- | :--- |
| **1** | **宿主生命周期（`activate` / `deactivate` / `uninstall`）** | `vesper activate`、`vesper deactivate`（`disable`）、`vesper uninstall` | 对 Claude Code 与 Cursor 配置做非破坏性增量合并或移除（`0600` 原子落盘 + 修改前 `0600` 备份，遇软链退出码 `2` 拒绝），卸载前先自动摘除钩子并默认保留 `~/.vesper` 数据（除非显式传 `--purge-data`）。 |
| **2** | **投机能力事务（`tx`）** | `vesper tx run\|undo\|read\|status` | **“只撤回 AI 改坏的，完整保住你亲手改的”**：以 `L0`（`0` 份磁盘预快照、`0 B` 撤销暂存）或 `L1`（APFS `clonefile(2)` / 跨平台 CoW 暂存、`O(\|Delta\|)` 裁剪撤销环 `DAR = 1.0x`、超 `--max-deletes` 退出码 `70` 自动熔断）包裹命令，配合 macOS Seatbelt 内核围栏（`macos_seatbelt`）或跨平台诚实门禁（`portable_tx_gate`）、`19+1` MVCC 人工编辑保护（`UNDONE` vs `UNDONE_PARTIAL_MVCC`、`--dry-run`、冲突 diff 披露、`--verify-cmd` `deliverable_ready` 门禁、`--depends-on` 退出码 `75`）及统一 CAS 因果折叠（`0` MCP Schema 启动税）。 |
| **3** | **日志分页与检索（`exec` / `page` / `search`）** | `vesper exec -- <cmd>`、`vesper page <id>`、`vesper search <query>` | 在进程边界截获超长输出（`>= 4096 B` 或 `>= 80` 行），将原始流写入 SHA-256 CAS，返回 `<= 1400 B` 高信号故障切片，写入双 FTS5（`porter` + `trigram` RRF `< 2 ms` 召回），并在连续同类失败时触发 `exit 125` 熔断。 |
| **4** | **38 锁机械置换收据（`rules`）** | `vesper rules [--workspace <dir>] [--file <path>...]` | 在纯 Rust 单二进制内原生运行（零 Python 依赖），展示 `38` 把内置运行时锁（`28` 把去程锁 + `10` 把回程/驾驶舱锁），对本地 `CLAUDE.md` / `AGENTS.md` / `.cursorrules` 做三桶审计（`COVERED_BY_BUILTIN`、`CODIFIABLE_TO_G8`、`KEEP_AS_PROSE`），严格识别 `unless`/`除非` 等例外保留行。 |
| **5** | **上手审计、战术卡与自检（`up` / `card` / `doctor`）** | `vesper up`、`vesper card`（`gain`）、`vesper doctor` | `< 5 s` 扫描近 7 天会话浪费与脱敏险情并运行隔离演练（`vesper up`），导出 `0600` 缓存诚实 SVG 勋章（`vesper card --svg`），核验 SQLite WAL、FTS5、引擎版本对齐与各宿主接管范围（`vesper doctor`）。 |
| **6** | **上下文体检与无损瘦身（`xray` / `slim`）** | `vesper xray [path] --share --svg card.svg`、`vesper slim memory\|skills\|rules\|undo\|status` | 零写入统计第 0 轮规则/记忆字节、去重 Skill、MCP 与 KV-Cache 破坏项，可逆瘦身 `MEMORY.md`、`SKILL.md` 与四端规则块（Python 控制面）。 |
| **7** | **本地只读驾驶舱（`ui`）** | `vesper ui [--port 0] [--idle-timeout 1800] [--export-html PATH]` | 启动 `127.0.0.1` 五锁只读深石墨仪表盘或导出离线 `0600` 单文件 HTML 快照（Python 控制面）。 |
| **8** | **Poteto 自进化与多模型会诊（`evolve` / `council`）** | `vesper evolve ruminate\|ablate\|principles\|init`、`vesper council models\|ask\|review` | 从本地会话日志反刍高频摩擦、运行盲评换位 A/B 消融、门禁 `PRINCIPLES.md` / `GOALS.md`，并调用本机异构 CLI 做零密钥防递归复审（Python 控制面）。 |

---

## 第 2.5 层 `VTX` 投机能力事务（`vesper tx`）

**“只撤回 AI 改坏的，完整保住你亲手改的”**：当 AI 事务修改了 `20` 个文件，随后你亲手在磁盘上改了其中 `1` 个文件时，`vesper tx undo <tx_id>` 会按字节精确回滚其余 `19` 个无冲突文件（校验 `pre_sha256`），`100%` 保留你亲手改过的那 `1` 个文件（`0` 覆盖），并并列披露回滚范围与冲突复核状态：

- **无冲突全量回滚（`0` 冲突）**：`status = "UNDONE"`，`reverted_count = 20`，`conflict_count = 0`，`review_required = false`。
- **MVCC 部分回滚（`>= 1` 个冲突保留）**：`status = "UNDONE_PARTIAL_MVCC"`，`reverted_count = 19`，`conflict_count = 1`，`review_required = true`（明确提示 `"Partial undo: 19 file(s) reverted, 1 conflict preserved for review"`），同时把事务前基线存档至 `<state_dir>/vtx/conflicts/<tx_id>/` 并输出有界统一 diff 摘要。被跳过的冲突文件会整份原样保留（包含其中尚未拆分的 AI 改动），留给人工核对而非静默覆盖。
- **回滚前零写入预演与回滚后工程校验（`--dry-run` 与 `--verify-cmd`）**：`vesper tx undo <tx_id> --dry-run` 零写盘预测 `would_revert` 与 `would_preserve_conflicts`；传入 `--verify-cmd "<check>"` 会在回滚后自动执行构建或单测校验（失败返回退出码 `76`），仅当 `conflict_count == 0` 且 `verification_status == "passed"` 时才将 `deliverable_ready` 置为 `true`。
- **临时内核能力围栏与跨平台诚实披露**：在 macOS Rust 二进制下（`cap_backend = "macos_seatbelt"`），`vesper tx run` 在工作区外生成临时 `0600` XNU Seatbelt 配置（工作区内 `0` 隐藏文件残留），阻断 `.env` 密钥数据读取（保留 `stat`/`lstat` 使 `git status` 零误伤）、阻断 `.git/hooks` 与 `~/.local/bin` 持久化写入、阻断外网连接及 `localhost:9233` 宿主机 Chrome CDP 端口；在 Linux 或纯 Python wheel 环境下诚实报告 `cap_backend = "portable_tx_gate"`，执行 CoW 暂存与提交后爆炸半径 / `.git/hooks` 回滚门禁，绝不伪造内核隔离声明。
- **`L0` 零磁盘暂存、`L1` `DAR = 1.0x` 与 `O(1)` 内存统一 CAS 因果折叠**：`--tier L0` 不写磁盘预快照（`0 B` 撤销暂存）；`--tier L1` 自动跳过 `.gitignore` 重目录（如 `node_modules/`、`target/`），超 `--max-deletes` 自动熔断恢复（退出码 `70`），提交时仅保留真实变更文件的基线（`O(|Delta|)`，`DAR = 1.0x`），传递失效下游 `--depends-on` 事务链（退出码 `75`），并以 `O(1)` 内存把超长日志流式写入统一 SHA-256 CAS（中段硬故障与 `exit 0` 高危告警双优先级锚点保持 `10/10` 召回，支持 `< 2 ms` `vesper tx read --verify` 与 `vesper page --verify` 互读，`0` MCP Schema 启动税）。

---

## 诚实安全边界

VesperOS 全部安全边界以本地确定性代码落实，并如实披露覆盖范围与限制：

### 1. 护栏冷启动与防护边界
- **`<= 2.5 ms` 原生 Rust 钩子与 `<= 19.0 ms` Python 标准库快路径**：`vesper hook <host>` 在 `<= 2.5 ms` 内完成 `G1`--`G8` 与 `Stop` 校验且零命令篡改（与 `python3 -B -S` 下的 `python/03_guards/redline_guard.py` 保持 `68/68` 严格等价）。
- **钩子 vs PATH 垫片 vs OS 沙盒**：
  - **宿主编辑器钩子（`vesper activate` / `vesper install-hooks`）**：在 Claude Code、Cursor、Antigravity 或 `--protocol generic` 编排器工具调用前直接拦截（见 [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)）。
  - **PATH 垫片（`vesper activate --preset recommended`）**：拦截经 `PATH` 解析的 13 个写命令（`rm`、`mv`、`cp`、`dd`、`truncate`、`sed`、`tee`、`ln`、`install`、`rsync`、`patch`、`tar`、`unzip`）并校验内联 SHA-256；不拦截 `/bin/rm` 绝对路径或进程内 `os.remove()`。
  - **OS 沙盒（`HealArbiter`）**：在独立 `git worktree` 中通过 macOS Seatbelt（`sandbox-exec`）或 Linux `bubblewrap`（`bwrap`）跑四关建设性验证与防篡改测试集（`immutable_paths`）；`--mode unattended` 下沙盒探测失败默认 fail-closed。
- **外置脚本静态边界与 G6 密钥**：内联 `python -c`、Heredoc、Here-String 与管道静态解析；磁盘外置脚本不在钩子内动态追踪，请在 `.vesper/protected_paths.json` 的 `guarded_script_patterns` 中显式保护，并优先采用离线 `ssh-ed25519` 私钥签发 G6 解锁信封。
- **发布机（macOS）显式未实测项**：Linux `systemd` 与 `bwrap` 探测由 GitHub Actions `ubuntu-24.04` 与 `ubuntu-latest` CI 覆盖；真实 Linux 内核 `bwrap --unshare-net`（需非特权 userns）、上游 `srt` 二进制及嵌套 `sandbox-exec rc=71` 容器在本地 macOS 发布机上保持显式未实测声明。

### 2. `127.0.0.1` 五锁只读驾驶舱（`vesper ui`）
- **AST 网络隔离**：`http`、`socket`、`socketserver`、`urllib`、`webbrowser` 仅允许出现在 `python/04_cockpit/`，其余全部生产模块零网络标准库导入。
- **环回绑定、256 位锚点令牌、零写盘与空闲自动退出**：硬编码 `127.0.0.1` 与精确 `Host` 校验（伪造返回 `403`）、`#t=<token>` 引导并强制经 `X-Vesper-Token` 传输、严格 CSP（`default-src 'none'; frame-ancestors 'none'`）、仅允许 `GET`/`HEAD`（`405` 拒绝写动词，全程零写盘与纯 `textContent` 渲染），以及 `--idle-timeout`（默认 `1800 s`）空闲自动关闭。

---

## 心智模型与第 2.5 层双向咽喉海关架构

- **大模型**（Claude / GPT / Gemini）= 发动机
- **第 2 层（编程智能体宿主：Claude Code、Codex CLI、Cursor、Antigravity、通用钩子）**= 方向盘与车壳（完整保留宿主原生审批与 Auto Mode，零厂商绑定）
- **第 2.5 层（VesperOS —— 本地双向咽喉海关）**：
  - **向下（去程出境海关 `vesper-guard` / `python/03_guards`，`<= 2.5 ms` Rust，`68/68` 严格等价）**：在操作系统执行前完成 G1-G8 与 `Stop` 确定性安检，严守 **零命令篡改**，拦截 13 个写工具、PAX/ZIP Zip-Slip 与软链逃逸，执行单调提示词字节上限。
  - **向上（回程入境海关 `vesper-ctx` / `python/02_kernel`，`30/30` 严格等价，`< 1.0 ms` 双 FTS5）**：无损折叠超长输出（`>= 4 KB` 或 `>= 80` 行 -> `<= 1.4 KB` 报错摘要 + `[...elided Lx-Ly...]`），统一落盘 SHA-256 CAS，支持 `porter`+`trigram` RRF `vesper search`、`vesper page` 精确回读、4 把透传锁及 `exit 125` 连败熔断。
  - **投机能力事务引擎（`crates/vesper/src/vtx` / `python/02_kernel/vtx_portable.py`，`12/12` 严格等价）**：macOS Seatbelt 内核围栏与跨平台诚实事务门禁、`L0` 零暂存只读执行、`L1` APFS `clonefile(2)` CoW 暂存并裁剪至 `O(|Delta|)`（`DAR = 1.0x`）、`exit 70` 爆炸半径熔断、`19+1` MVCC 人工编辑保护（`UNDONE_PARTIAL_MVCC`）及统一 CAS 因果锚点折叠。
  - **单二进制生命周期与共享 `vesper-core` 底座（`crates/vesper/src/{rules_cmd,lifecycle_cmd}.rs`，`8/8` 严格等价）**：原生 `38` 锁 `vesper rules`、非破坏性 `0600` `vesper activate` / `deactivate` / `uninstall`、SHA-256 强制校验 POSIX `install.sh`、`vesper up`、`vesper card`/`gain`，以及可选 Python 控制面（`vesper xray`/`slim`、`vesper ui`、`vesper evolve`/`council`）。
- **第 3 层（本机操作系统进程、文件系统与模型上下文窗口）**= macOS / Linux 进程与 PATH 垫片、Git 工作区与受保护文件、零网络 Cargo 锁（`deny.toml`），以及模型上下文与 5 小时额度预算。

| 层级 | 目录 | 模块内容 |
| :--- | :--- | :--- |
| **护栏与安装生命周期** | `python/03_guards/`、`scripts/` | `redline_guard`（`_redline_ast`、`_redline_crypto`、`_redline_g3`、`_redline_g8`、`_redline_policy`、`_redline_prompt_budget`、`_redline_write_targets`）、`activation_manager`、`hardening_manager`、`shim_generator`、`heal_arbiter`、`undo_journal`、`escalation_triage`、`evolution_guard`、`privacy_lint`、`doc_parity_lint`、`fast_verify`；发版打包与校验安装器 `scripts/package_release.py`、`scripts/install.sh` |
| **内核与契约** | `python/01_contracts/`、`python/02_kernel/` | 11 份 JSON Schema 与运行时锁清单（`builtin_mechanical_catalog.json`）、`_cli_handlers`、`ledger_spine`（`up`/`down`）、`vtx_portable`（`vesper tx`）、`output_pager`（`exec`/`page`/重试熔断/瘦身器）、`adapters`、`constitution_compiler`、`fast_scan_cache` |
| **上下文、驾驶舱与自进化** | `python/04_cockpit/`、`python/05_engines/`、`python/07_context/`、`python/08_evolve/` | `cockpit_server`（`127.0.0.1` 五锁只读 UI）；`rule_receipt`、`rule_crystallizer`、`_rule_lexicon`、`mutation_tester`；`context_xray` 与 `memory_slimmer`；`poteto_loop`（`ruminate`、`ablate`、`principles`、`init`）与 `model_council`（`models`、`ask`、`review`） |
| **Rust 工作区与一致性套件** | `crates/`、`conformance/`、`contrib/labs/` | 零网络单二进制 Rust `0.0.17` 工作区（`vesper-core`、`vesper-guard`、`vesper-ctx`、`vesper-hud`、`vesper` 与 `deny.toml`）；7 套黑盒一致性测试（`181/181` 向量全量通过：`68` 条 `hook_guard`、`30` 条 `pager_exec`、`32` 条 `policy_ir`、`17` 条 `cockpit_http`、`14` 条 `ablate_scoring`、`12` 条 `vtx`、`8` 条 `lifecycle`）；归档早期实验原型（`contrib/labs/`） |

---

## 开发者与源码构建参考

普通用户只需使用第 1 步的单个预编译 `vesper` 二进制即可完成日常防护与事务回滚。若需二次开发、使用 Python 控制面扩展命令（`vesper ui`、`vesper xray`、`vesper slim`、`vesper evolve`、`vesper council`、G8 规则编译）或从源码离线编译，可使用双零依赖 Python wheel（`requires = []`、`dependencies = []`，隔离安装在 `vesper_os/` 命名空间内，`vesper doctor` 扫描包内 `62` 个核心文件）与离线 Cargo 工作区：

```sh
# 1. 从源码离线编译零网络 Rust 单二进制
cargo build --release --offline
target/release/vesper up --sessions-dir /path/to/sessions --days 7 --json

# 2. 安装双零依赖 Python 3.9+ 标准库控制面 wheel（锁定 @v0.0.17）
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v0.0.17

# 3. Python 控制面与进阶 CLI 命令参考（驾驶舱、X-Ray、瘦身、Poteto 进化、会诊、不可变加固）
vesper up --json
vesper ui --port 0 --idle-timeout 1800
vesper ui --export-html /tmp/cockpit.html --json
vesper search "migration checksum"
vesper card --svg /tmp/vesper_card.svg && vesper gain --json
vesper xray . --share --svg context_card.svg
vesper slim memory MEMORY.md --plan && vesper slim memory MEMORY.md --apply
vesper evolve init --workspace .
vesper evolve ruminate --sessions-dir ~/.claude/projects --min-sessions 2 --json
vesper evolve ablate --rule-file rule.md --tasks-file tasks.json --pack-dir /tmp/pack --json
vesper evolve principles --workspace . --json
vesper council models --json
vesper council review --diff patch.diff --author-vendor anthropic --require-heterogeneous --json
vesper install-hooks --client generic --dry-run
vesper policy validate .vesper/protected_paths.json --json
vesper harden --level immutable --json && vesper audit --json

# 4. 运行 181/181 跨语言一致性套件与多核 Tier 0 / Tier 1 / Tier 2 验收门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B conformance/run_oracle.py --strict-rust-decisions --rust-pager
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 1 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 2 --json
```

GitHub Actions 在 `ubuntu-24.04` 上测试 Python `3.9`，在 `ubuntu-latest` 上测试 Python `3.11` 与 `3.12`（包含 Rust 单二进制打包、SHA-256 校验与宿主生命周期单测 `tests/test_single_binary_lifecycle.py`、离线零依赖 wheel 安装 `62` 个文件、`privacy_lint`、`doc_parity_lint`、纯英文门禁与 Linux `systemd` 单元校验），并由 [`.github/workflows/release.yml`](.github/workflows/release.yml) 执行跨平台产物构建与校验发版。

- 单二进制安装、升级与宿主生命周期完整说明见 [docs/INSTALL_AND_LIFECYCLE.md](docs/INSTALL_AND_LIFECYCLE.md)。
- 客户端无关钩子协议与适配器指南见 [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)。
- 贡献指南与四道 PR 硬门禁见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。
- Python 代码基于 [MIT License](LICENSE) 发布。Rust 工作区的 Cargo 清单声明 Apache-2.0。
