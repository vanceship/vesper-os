# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v0.0.16` · `第 2.5 层本地双向咽喉海关` · `100% Python 标准库 + 零网络 Rust 工作区` · `Python 运行与构建双零依赖` · `宿主无关` · `本地优先` · `MIT 许可（Python）` · [变更日志](CHANGELOG.md) · [English](README.md) | 简体中文

> VesperOS v0.0.16 定位于 **第 2.5 层本地双向咽喉海关（Layer 2.5 Bidirectional Chokepoint Customs）**，卡在 **第 2 层（自主编程智能体宿主：Claude Code、Codex、Cursor、Antigravity 或任意通用 JSON 钩子/CLI 客户端）** 与 **第 3 层（本机操作系统进程、文件系统与模型上下文窗口）** 之间。采用 Python 3.9+ 标准库实现 `<= 19.0 ms` 确定性物理护栏，并配套零网络 Rust `0.0.16` 单二进制（`<= 2.5 ms` G1-G8 零篡改去程海关钩子并原生兼容 Claude Code 与 Cursor camelCase 跨宿主钩子、SHA-256 CAS + 双 FTS5 无损回程分页检索与三次连败熔断、`< 5 s` 7 天真实浪费与险情审计 `vesper up`，以及缓存诚实抵扣的 `vesper card`/`gain` 战术勋章 SVG），新增 **第 2.5 层 `VTX` 能力围栏投机事务引擎（`vesper tx`）**——**“只撤回 AI 改坏的，完整保住你亲手改的”**——同时内置开箱即用 `38` 锁机械置换收据（`vesper rules`），整合无损上下文瘦身、Poteto 自进化闭环、零密钥防递归多模型会诊与 `127.0.0.1` 五锁只读驾驶舱。

```sh
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v0.0.16
# 1. 运行 5 秒只读上下文体检 + 2 项安全与日志折叠实景演练（加 --activate 启用写垫片）：
vesper up
# 2. 运行 VTX 投机能力事务（“只撤回 AI 改坏的，完整保住你亲手改的”）：
vesper tx run -- pytest -q
vesper tx undo <TX_ID> --dry-run
vesper tx undo <TX_ID> --verify-cmd "pytest -q"
vesper tx read <TX_ID> --lines 1:80 --verify
# 3. 打开 127.0.0.1 五锁只读驾驶舱（或离线导出 0600 单文件 HTML 快照）：
vesper ui
vesper ui --export-html /tmp/vesper_cockpit.html
# 4. 进程边界折叠超长构建/测试日志并拦截死循环重试：
vesper exec -- pytest -q
vesper page <PAGE_ID> --lines 1:80
# 5. 零写入做上下文三账本体检，无损瘦身 MEMORY.md / SKILL.md / 四端规则文件：
vesper xray . --share --svg context_card.svg
vesper slim memory MEMORY.md --plan && vesper slim memory MEMORY.md --apply
# 6. 运行 Poteto 自进化闭环与零密钥异构多模型代码复审：
vesper evolve ruminate --sessions-dir ~/.claude/projects
vesper evolve principles --workspace .
vesper council review --diff patch.diff --author-vendor anthropic --require-heterogeneous
```

![VesperOS 第 2.5 层双向咽喉海关架构图](docs/architecture-16x9.zh-CN.png)

<details>
<summary>竖版架构图（3:4）</summary>

<p align="center">
  <img src="docs/architecture-3x4.zh-CN.png" alt="VesperOS 第 2.5 层竖版架构图" width="600">
</p>

</details>

---

## 核心工作流（`v0.0.16`）

直接执行 `vesper` 会输出 12 行零写入状态卡（已检测本地 CLI、静态启动规则字节数与护栏激活态）。`vesper --help` 将常用命令收口为清晰的工作流（完整 70+ 底层命令见 `vesper --help-all`）：

| 编号 | 工作流 | 核心命令 | 实际作用 |
| :--- | :--- | :--- | :--- |
| **1** | **上手体检与启停（`up` / `down`）** | `vesper up [--activate --preset recommended]`、`vesper down` | 5 秒完成只读 Context X-Ray 与 2 项实景演练（用 `-B -S redline_guard.py` 拦截合成 `rm -rf` 诱饵，用分页器折叠 20 KB 失败日志并回读验 SHA-256）；按需事务化安装 13 命令写垫片，`vesper down` 一键干净卸载。 |
| **2** | **投机能力事务（`tx`）** | `vesper tx run\|undo\|read\|status` | **“只撤回 AI 改坏的，完整保住你亲手改的”**：以 `L0`（`0` 份磁盘预快照、`0 B` 撤销暂存）或 `L1`（APFS `clonefile(2)` / 跨平台 CoW 暂存、`O(\|Delta\|)` 裁剪撤销环 `DAR = 1.0x`、超 `--max-deletes` 退出码 `70` 自动熔断恢复）包裹命令，配合 macOS Seatbelt 内核围栏（`macos_seatbelt`）或跨平台诚实事务门禁（`portable_tx_gate`）、`19+1` MVCC 人工编辑保护（`UNDONE` vs `UNDONE_PARTIAL_MVCC`、`--dry-run`、冲突 diff 披露、`--verify-cmd` `deliverable_ready` 门禁、`--depends-on` 退出码 `75` 血缘失效）及 `O(1)` 内存统一 CAS 因果锚点折叠（`0` MCP Schema 启动税）。 |
| **3** | **本地只读驾驶舱（`ui`）** | `vesper ui [--port 0] [--idle-timeout 1800] [--export-html PATH]` | 启动 `127.0.0.1` 五锁只读深石墨仪表盘，展示 5 张真实本地数据卡片（护栏接线、折叠/原始日志分栏对比阅读器、Context X-Ray 三账本、可逆撤回与瘦身账本、Poteto 进化与会诊状态），或导出离线 `0600` 单文件 HTML 快照。 |
| **4** | **日志分页与重试熔断（`exec` / `page`）** | `vesper exec -- <cmd>`、`vesper run -- <cmd>`、`vesper page <id>` | 在进程边界截获超长输出（`>= 4096 B` 或 `>= 80` 行），将原始字节带 SHA-256 存入 `<state_dir>/pages/` 与统一 CAS，仅返回 `<= 1400 B` 高信号报错摘要；工作区未变且同类报错连败时触发熔断（退出码 `125`）。 |
| **5** | **上下文体检与无损瘦身（`xray` / `slim`）** | `vesper xray [path] --share --svg card.svg`、`vesper slim memory\|skills\|rules\|undo\|status` | 零写入统计第 0 轮规则/记忆字节、去重 Skill、MCP 与 KV-Cache 破坏项；无损外迁 `MEMORY.md`（SHA-256 字节守恒证明）、批量设置 Skill `disable-model-invocation: true`、四端托管块渲染规则（`CLAUDE.md`/`AGENTS.md`/`.cursorrules`/`GEMINI.md`），冲突安全一键撤回（`vesper slim undo --latest`）。 |
| **6** | **Poteto 自进化闭环（`evolve`）** | `vesper evolve ruminate\|ablate\|principles\|init` | 从本地会话日志反刍高频摩擦、构造盲评换位 A/B 消融实验，并对 `PRINCIPLES.md` 与 `GOALS.md` 实施二元权衡与防刷分门禁。 |
| **7** | **零密钥多模型会诊（`council`）** | `vesper council models\|ask\|review` | 直接调用本机已安装的 CLI（`claude`、`codex`、`gemini` 或受信任配置），零 API 密钥，带递归深度保险丝、立即关闭 stdin、有界输出截获与进程组超时清理；产出带 SHA-256 的复审回执，严格区分 `heterogeneous_verified` 与 `same_vendor_advisory`。 |
| **8** | **护栏、加固与瞬时撤回** | `vesper doctor`、`vesper harden`、`vesper audit`、`vesper rules`、`vesper undo` | 检查实时覆盖率（`--require-active`）与 `vtx_capability_backend`、WAL 可逆不可变加固（`uchg`/`chattr +i` 降级 `chmod a-w`）、机械提示词转 G8 Zero-ACE 声明式 IR，以及 10 分钟 APFS CoW 快照与 30 天同卷墓碑。 |

---

## 第 2.5 层 `VTX` 投机能力事务（`vesper tx`）

**“只撤回 AI 改坏的，完整保住你亲手改的”**：当 AI 事务修改了 `20` 个文件，随后你亲手在磁盘上改了其中 `1` 个文件时，`vesper tx undo <tx_id>` 会按字节精确回滚其余 `19` 个无冲突文件（校验 `pre_sha256`），`100%` 保留你亲手改过的那 `1` 个文件（`0` 覆盖），并并列披露回滚范围与冲突复核状态：

- **无冲突全量回滚（`0` 冲突）**：`status = "UNDONE"`，`reverted_count = 20`，`conflict_count = 0`，`review_required = false`。
- **MVCC 部分回滚（`>= 1` 个冲突保留）**：`status = "UNDONE_PARTIAL_MVCC"`，`reverted_count = 19`，`conflict_count = 1`，`review_required = true`（明确提示 `"Partial undo: 19 file(s) reverted, 1 conflict preserved for review"`），同时把事务前基线存档至 `<state_dir>/vtx/conflicts/<tx_id>/` 并输出有界统一 diff 摘要，让你一眼看清该保留文件中残留的混合改动。
- **回滚前零写入预演与回滚后工程校验（`--dry-run` 与 `--verify-cmd`）**：`vesper tx undo <tx_id> --dry-run` 零写盘预测 `would_revert` 与 `would_preserve_conflicts`；传入 `--verify-cmd "<check>"` 会在回滚后自动执行构建或单测校验（失败返回退出码 `76`），仅当 `conflict_count == 0` 且 `verification_status == "passed"` 时才将 `deliverable_ready` 置为 `true`。
- **临时内核能力围栏与跨平台诚实披露**：在 macOS Rust 二进制下（`cap_backend = "macos_seatbelt"`），`vesper tx run` 在工作区外生成临时 `0600` XNU Seatbelt 配置（工作区内 `0` 隐藏文件残留），内核态阻断 `.env` 密钥数据读取（保留 `stat`/`lstat` 使 `git status` 与目录监听零误伤）、阻断 `.git/hooks` 与 `~/.local/bin` 持久化写入、阻断外网连接及 `localhost:9233` 宿主机 Chrome CDP 调试端口；在 Linux 或纯 Python wheel 环境下诚实报告 `cap_backend = "portable_tx_gate"`，通过 CoW 暂存与提交门禁自动回滚超限删除与未授权 `.git/hooks`/`.git/config` 改动，绝不伪造内核隔离声明。
- **`L0` 零磁盘暂存、`L1` `DAR = 1.0x` 与 `O(1)` 内存统一 CAS 因果折叠**：`--tier L0` 不写磁盘预快照（`0 B` 撤销暂存）。Seatbelt 直接阻止工作区写入，跨平台门禁在内存保留受管理文件的原始内容供回滚；`--tier L1` 自动跳过 `.gitignore` 重目录（如 `node_modules/`、`target/`），超 `--max-deletes` 自动熔断恢复（退出码 `70`），提交时仅保留真实变更文件的基线（`O(|Delta|)`，`DAR = 1.0x`），传递失效下游 `--depends-on` 事务链（退出码 `75`），并以 `O(1)` 内存把超长日志流式写入统一 SHA-256 CAS（中段硬故障与 `exit 0` 高危告警双优先级锚点在定位基准集保持 `10/10` 召回，支持 `< 2 ms` `vesper tx read --verify` 与 `vesper page --verify` 互读，`0` MCP Schema 启动税）。

---

## 5 步 Poteto 自进化工程闭环

避免提示词越叠越长却无人验证有效，VesperOS v0.0.16 提供可审计的 5 步闭环：

1. **反刍挖坑（`vesper evolve ruminate`）**：只读扫描本地会话 JSONL，配对助手输出与用户纠偏，脱敏密钥与 `/Users/<name>` 路径，仅提炼在 `>= 2` 个不同会话中重复出现的摩擦指纹，绝不直接改用户规则文件。
2. **原则与目标门禁（`vesper evolve init` / `vesper evolve principles`）**：要求 `PRINCIPLES.md` 每条明确写清二元取舍（`A over B`），要求 `GOALS.md` 齐备 `Baseline` / `Target` / `Metric` / `Guardrail` 四要素且禁止 `TBD`/`TODO`/`N/A`，两份文件硬卡 `<= 100` 行、`<= 6000 B`。
3. **盲评换位消融（`vesper evolve ablate`）**：生成零考题泄露、位置对调的双轮盲评包，自动剔除位置偏置并给出 `KEEP` / `DROP_CANDIDATE` / `INCONCLUSIVE` 裁决（实跑本地模型 CLI 必须显式传 `--run --yes` 确认）。
4. **异构多模型复审（`vesper council review`）**：带 `VESPER_DEPTH=1` 防递归锁调用本机异构厂商 CLI 审查 diff，核验厂商来源后签发回执，直接对接 `vesper evolve verify-receipt`。
5. **观测与结晶（`vesper ui` / `vesper rules apply`）**：在只读驾驶舱查看真实账本、折叠日志、瘦身记录与会诊状态，或将验证通过的机械规则编译为 G8 零代码执行（Zero-ACE）声明式 IR 运行时拦截。

```sh
# 初始化 PRINCIPLES.md 与 GOALS.md 模板并运行机械校验
vesper evolve init --workspace .
vesper evolve principles --workspace . --json

# 只读挖掘本地会话中的高频纠偏模式（自动脱敏）
vesper evolve ruminate --sessions-dir ~/.claude/projects --min-sessions 2 --json

# 生成盲评换位消融包并对评判结果计分
vesper evolve ablate --rule-file candidate_rule.md --tasks-file tasks.json --pack-dir /tmp/ablate_pack --json
vesper evolve ablate --pack-dir /tmp/ablate_pack --score /tmp/judgments.json --json

# 探测本机模型 CLI 并执行防递归异构 diff 复审
vesper council models --json
vesper council review --diff /tmp/candidate.diff --author-vendor anthropic --require-heterogeneous --json
```

---

## 诚实安全边界

VesperOS 全部安全锁以纯标准库代码落实，并明确标出覆盖范围与边界：

### 1. `127.0.0.1` 五锁只读驾驶舱（`vesper ui`）
- **锁 1（AST 网络隔离）**：`http`、`socket`、`socketserver`、`urllib`、`webbrowser` 仅允许出现在 `python/04_cockpit/`；仓库其余全部生产模块保持零网络标准库导入。
- **锁 2（环回绑定与精确 `Host` 校检）**：绑定地址硬编码 `127.0.0.1`（不暴露 `--host` 参数），每个连接设置 `5.0 s` 超时防慢速连接拖死；缺失、重复或伪造 `Host` 头（非 `127.0.0.1:<port>` 或 `localhost:<port>`）一律直接返回 `403`。
- **锁 3（256 位 `#t=<token>` 引导与同源防御）**：启动生成 256 位随机令牌，通过地址栏锚点 `/#t=<token>` 传入后立即用 `history.replaceState` 擦除，API 请求强制经 `X-Vesper-Token` 头校验；查询串传 token（`/?token=...` 或 `/api/*?token=...`）、跨源 `Origin` 或非 `same-origin`/`none` 的 `Sec-Fetch-Site` 均返回 `403`。全量响应附带严格 CSP（`default-src 'none'; frame-ancestors 'none'`）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store`，且零 CORS 头。
- **锁 4（严格只读、零写盘与 XSS 免疫）**：仅允许 `GET`/`HEAD`（其他动词返回 `405` + `Allow: GET, HEAD`）。所有 HTTP 接口零写盘（读取折叠页不改 `readback_count` 也不写 `ledger.jsonl`）。前端全量使用 `textContent`（零动态 `innerHTML`），`--export-html` 原子写 `0600` 文件并对内嵌 JSON 转义 `<`/`>`/`&`/`\u2028`/`\u2029` 阻断 `</script>` 逃逸，同时对敏感令牌与路径执行 `[REDACTED]` 脱敏。
- **锁 5（空闲自动退出）**：超过 `--idle-timeout`（默认 `1800 s`）无有效请求自动关闭服务与监听端口，不被闲置原始 TCP 连接卡死。

### 2. 护栏冷启动与防护边界
- **`<= 19.0 ms` 快路径**：`python/03_guards/redline_guard.py` 在 `python3 -B -S` 下惰性加载 AST、加解密、策略、提示词预算、G8 IR 与写目标解析器，良性只读快路径中位冷启动保持 `<= 19.0 ms`。
- **钩子 vs PATH 垫片 vs OS 沙盒**：
  - **原生钩子（`vesper install-hooks`）**：在 Claude Code、Antigravity 或 `--protocol generic` 编排器工具调用前直接拦截（见 [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)）。
  - **PATH 垫片（`vesper activate --preset recommended`）**：拦截经 `PATH` 解析的 13 个写命令（`rm`、`mv`、`cp`、`dd`、`truncate`、`sed`、`tee`、`ln`、`install`、`rsync`、`patch`、`tar`、`unzip`）并做内联 SHA-256 漂移校验；不拦截 `/bin/rm` 绝对路径或进程内 `os.remove()`。
  - **OS 沙盒（`HealArbiter`）**：在独立 `git worktree` 中通过 macOS Seatbelt（`sandbox-exec`）或 Linux `bubblewrap`（`bwrap`）跑四关建设性验证与防篡改测试集（`immutable_paths`）；`--mode unattended` 下沙盒探测失败默认 fail-closed。
- **外置脚本静态边界**：内联 `python -c`、Heredoc、Here-String 与管道由 `redline_guard.py` 静态分析；磁盘外置脚本不会在运行时动态追踪，请在 `.vesper/protected_paths.json` 的 `guarded_script_patterns` 中显式声明，要求交互确认或匹配精确 SHA-256 的已签名 `run_guarded_script` G6 解锁信封。
- **G6 解锁密钥**：生产环境优先使用非对称 `ssh-ed25519`（人工离线私钥），避免仅靠共享环境变量 HMAC。
- **发布机（macOS）显式未实测项**：Linux `systemd` 与 `bwrap` 探测由 GitHub Actions `ubuntu-latest` CI 覆盖；真实 Linux 内核 `bwrap --unshare-net`（需非特权 userns）、上游 `srt` 二进制、嵌套 `sandbox-exec rc=71` 容器及真实 Claude Code 宿主会话在本地 macOS 发布机上保持显式未实测声明。

---

## 心智模型与第 2.5 层双向咽喉海关架构

- **大模型**（Claude / GPT / Gemini）= 发动机
- **第 2 层（编程智能体宿主：Claude Code、Codex CLI、Cursor、Antigravity、通用钩子）**= 方向盘与车壳（完整保留宿主原生审批与 Auto Mode，零厂商绑定）
- **第 2.5 层（VesperOS —— 本地双向咽喉海关）**：
  - **向下（去程出境海关 `vesper-guard` / `python/03_guards`，`<= 2.5 ms` Rust，`68/68` 严格等价）**：在落到操作系统执行前完成 G1-G8 与 `Stop` 确定性安检，严守 **零命令篡改（Zero Command Mangling）**（`Allow` 与 `Neutral` 零 `updatedInput` 改写，绝不破坏宿主原生审批流），拦截 13 个写工具、PAX/ZIP Zip-Slip 与软链逃逸，并执行单调提示词字节上限。
  - **向上（回程入境海关 `vesper-ctx` / `python/02_kernel`，`30/30` 严格等价，`< 1.0 ms` 双 FTS5）**：在进程边界无损折叠超长输出（`>= 4 KB` 或 `>= 80` 行 -> `<= 1.4 KB` 高信号报错摘要 + `[...elided Lx-Ly...]`），将 `exit 0` 与非零输出统一落盘 SHA-256 CAS，支持 `< 1.0 ms` `porter`+`trigram` RRF `vesper search` 检索、`vesper page` 精确回读、4 把无条件透传锁，以及工作区未改连续第 3 次同类失败 `exit 125` 重试熔断。
  - **投机能力事务引擎（`crates/vesper/src/vtx` / `python/02_kernel/vtx_portable.py`，`12/12` 严格等价）**：临时 macOS Seatbelt 内核围栏（`macos_seatbelt`）与跨平台诚实事务门禁（`portable_tx_gate`），`L0` 只读执行（`0 B` 撤销暂存），`L1` APFS `clonefile(2)` CoW 暂存并裁剪至 `O(|Delta|)` 变更文件（`DAR = 1.0x`），爆炸半径超限自动回滚（`exit 70`），`19+1` MVCC 人工编辑保护（`UNDONE_PARTIAL_MVCC`、`--dry-run`、冲突 diff 披露、`--verify-cmd` `deliverable_ready` 门禁、`--depends-on` `exit 75`），以及统一 CAS 双优先级因果锚点折叠。
  - **共享 `vesper-core` 底座 + 免疫与战术面（`python/07_context`、`python/08_evolve`、`vesper-hud`、`python/04_cockpit`）**：`O_NOFOLLOW` `0600` 原子文件 I/O、SHA-256 CAS `blobs/`、SQLite WAL `state.sqlite`、`events.jsonl`、零代码执行 `PolicyIR`、`vesper up`（`< 5 s` 7 天真实浪费与脱敏险情审计 + 3 项隔离沙箱演练）、`vesper card`/`gain`（`1.0x`/`0.10x` 缓存诚实暗色工业 SVG 账本）、`vesper xray`/`slim`、`vesper ui`（`127.0.0.1` 五锁只读驾驶舱）与 `vesper evolve`/`council`。
- **第 3 层（本机操作系统进程、文件系统与模型上下文窗口）**= macOS / Linux 进程与 PATH 垫片、Git 工作区与受保护文件、零网络 Cargo 锁（`deny.toml`），以及模型上下文与 5 小时额度预算。

严格只依赖 **macOS / Linux + Git + Python 3.9+ 标准库**（`requires = []`、`dependencies = []`）与离线 **零网络 Rust 工作区**，无厂商绑定、无常驻守护进程、无云端遥测。

| 层级 | 目录 | 模块内容 |
| :--- | :--- | :--- |
| **护栏与仲裁** | `python/03_guards/` | `redline_guard`（`_redline_ast`、`_redline_crypto`、`_redline_g3`、`_redline_g8`、`_redline_policy`、`_redline_prompt_budget`、`_redline_write_targets`）、`activation_manager`、`hardening_manager`、`shim_generator`、`heal_arbiter`、`undo_journal`（10 分钟快照 + 30 天同卷墓碑）、`escalation_triage`、`evolution_guard`、`privacy_lint`、`doc_parity_lint`、`fast_verify` |
| **内核与契约** | `python/01_contracts/`、`python/02_kernel/` | 11 份 JSON Schema 与运行时锁清单（`builtin_mechanical_catalog.json`）、`_cli_handlers`、`ledger_spine`（`up`/`down` 与 `ledger.jsonl`）、`vtx_portable`（`vesper tx` 跨平台 CoW 与 MVCC 事务引擎）、`output_pager`（`exec`/`page`/重试熔断/Skill 与规则瘦身）、`adapters`、`constitution_compiler`、`fast_scan_cache` |
| **上下文体检与瘦身** | `python/07_context/` | 零写入三账本 `context_xray`（精确磁盘字节、可选会话遥测、可回收预览与 SVG 卡片）及 SHA-256 守恒 `memory_slimmer` |
| **自进化与多模型会诊** | `python/08_evolve/` | `poteto_loop`（`ruminate`、`ablate`、`principles`、`init`）与零密钥防递归 `model_council`（`models`、`ask`、`review`） |
| **驾驶舱** | `python/04_cockpit/` | `cockpit_server`（127.0.0.1 五锁只读 UI 与 `--export-html`） |
| **宪法源与引擎** | `python/00_constitution/`、`python/05_engines/`、`python/06_playbooks/` | `redlines.json`；提示词转代码 `rule_receipt`、`rule_crystallizer`、`_rule_lexicon`、`mutation_tester`；`prompt_to_code_extraction.md` |
| **Rust 工作区与一致性套件** | `crates/`、`conformance/`、`contrib/labs/` | 零网络单二进制 Rust `0.0.16` 工作区（`vesper-core`、`vesper-guard`、`vesper-ctx`、`vesper-hud`、`vesper` 与 `deny.toml`）；6 套黑盒一致性测试（`173/173` 向量全量通过：`68` 条 `hook_guard` Rust G1-G8 钩子严格对拍、`30` 条 `pager_exec` `--rust-pager` 对拍、`32` 条 `policy_ir`、`17` 条 `cockpit_http`、`14` 条 `ablate_scoring`、`12` 条 `vtx`）；归档早期实验原型（`contrib/labs/`） |

---

## 零依赖安装（uv / pipx / 源码直跑）

构建（`requires = []`）与运行（`dependencies = []`）均为 100% 标准库，wheel 隔离安装在 `vesper_os/` 命名空间内（`vesper doctor` 扫描包内 `62` 个核心文件，不包含 `contrib/`、`crates/` 与 `conformance/`）。

- **Python Wheel（`uv tool install` / `pipx` / `pip`）**：提供 100% Python 标准库运行时（`<= 19.0 ms` `-B -S` 护栏、`vesper up` 双演练体检与 13 命令写垫片配置、`vesper ui`、`vesper xray`/`slim`、`vesper evolve`/`council`、`vesper rules`，以及标准库版 `vesper card`/`gain` 与 SQLite FTS5 `vesper search` 回退实现）。
- **离线 Rust 单二进制（`cargo build --release --offline` -> `target/release/vesper`）**：提供 `<= 2.5 ms` 原生 Rust G1-G8 零篡改钩子（`target/release/vesper hook <host>`）、SHA-256 CAS + 双 FTS5 索引 `exec`/`page` 与 `< 2.0 ms` `search`，以及 `< 5 s` 7 天真实会话浪费与险情审计：

```sh
cargo build --release --offline
target/release/vesper up --sessions-dir /path/to/sessions --days 7 --json
```

```sh
# 方式 A：使用 uv 安装锁定版本 v0.0.16
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v0.0.16

# 方式 B：克隆后离线安装
git clone https://github.com/vanceship/vesper-os.git
cd vesper-os
uv tool install --no-build-isolation .
# 或：
pipx install --pip-args="--no-build-isolation --no-deps" .

# 方式 C：源码直跑（仅需 Python 3.9+ 与 Git）
PYTHONDONTWRITEBYTECODE=1 python3 -B python/vesper.py
```

---

## 钩子挂载与零闲置定时模板

可单独启用 `redline_guard` 而不开启其他层，协议规范见 [`docs/HOOK_PROTOCOL.md`](docs/HOOK_PROTOCOL.md)：

```sh
# 预览或原子合并 Claude Code、Antigravity 或通用协议钩子配置
vesper install-hooks --client claude-code --dry-run
vesper install-hooks --client claude-code --output /path/to/settings.json
vesper install-hooks --client generic --dry-run

# 校验自定义受保护路径策略并离线签发 G6 解锁信封
vesper policy validate .vesper/protected_paths.json --json
vesper sign-envelope --input ./draft_envelope.json --alg ssh-ed25519 --key-id human-ops --key-file /path/to/id_ed25519 --output ./signed_envelope.json

# 生成 macOS launchd 或 Linux systemd 零闲置事件滴答定时模板
vesper emit-timer --target launchd --interval 300 --state-dir /path/to/vesper-state
vesper emit-timer --target systemd --interval 300 --state-dir /path/to/vesper-state --output /path/to/units_dir
```

---

## 常用 CLI 速查

```sh
# 1. 上手体检、只读驾驶舱与状态核验
vesper
vesper up --json
vesper up --activate --preset recommended --json
vesper ui --port 0 --idle-timeout 1800
vesper ui --export-html /tmp/cockpit.html --json
vesper doctor --json && vesper doctor --require-active --json
vesper down --json

# 2. VTX 投机能力事务、进程边界日志分页、重试熔断、双 FTS5 检索与缓存诚实战术卡
vesper tx run -- pytest -q
vesper tx run --tier L0 -- git status
vesper tx undo <TX_ID> --dry-run
vesper tx undo <TX_ID> --verify-cmd "pytest -q" --json
vesper tx read <TX_ID> --lines 1:80 --verify
vesper tx status --limit 10 --json
vesper exec -- pytest -q
vesper page <PAGE_ID> --lines 1:80
vesper page <PAGE_ID> --grep FAILED
vesper search "migration checksum"
vesper card --svg /tmp/vesper_card.svg && vesper gain --json

# 3. Context X-Ray 与记忆/Skill/四端规则无损瘦身
vesper xray . --share --svg context_card.svg
vesper slim memory MEMORY.md --plan && vesper slim memory MEMORY.md --apply
vesper slim skills .agents/skills --all-non-dmi --plan
vesper slim rules --spec rules.json --targets claude,codex,cursor,gemini --plan
vesper slim status --json && vesper slim undo --latest

# 4. Poteto 自进化三件套与多模型 CLI 会诊
vesper evolve init --workspace .
vesper evolve ruminate --sessions-dir ~/.claude/projects --json
vesper evolve ablate --rule-file rule.md --tasks-file tasks.json --pack-dir /tmp/pack --json
vesper evolve principles --workspace . --json
vesper council models --json
vesper council ask --models claude,codex --prompt "Check edge cases" --json
vesper council review --diff patch.diff --author-vendor anthropic --require-heterogeneous --json

# 5. 护栏、机械置换收据、提示词转代码、不可变加固、四关自愈仲裁与瞬时撤回
vesper rules && vesper rules scan --diff
vesper rules --svg /tmp/vesper_rules.svg
vesper rules scan AGENTS.md --repo . --json
vesper rules apply --spec specs/no_env.json --no-source --repo . --ledger .vesper/rule_ledger.json --json
vesper rules promote --ledger .vesper/rule_ledger.json --rule-id RULE-FORBID-PATH-001 --gate-receipt /tmp/r.json --json
vesper harden --level immutable --json && vesper audit --json
vesper heal --repo /path/to/repo --finding /path/to/finding.json --immutable-path "tests/**" --mode unattended --json
vesper undo snapshot --target /path/to/draft.md --json
```

---

## 本地验收、持续集成与贡献

GitHub Actions 在 `ubuntu-24.04` 上测试 Python `3.9`，在 `ubuntu-latest` 上测试 Python `3.11` 与 `3.12`，覆盖核心与归档实验室单测、`privacy_lint`、`doc_parity_lint`、`vesper doctor`、离线零依赖 wheel 安装（`62` 个文件）、纯英文文档与 CLI 帮助门禁以及 Linux `systemd` 单元生成。详见 [CI 工作流](.github/workflows/ci.yml)。

```sh
# 1. 多核分层快验执行器（< 5s Tier 0 文档静态门禁、Tier 1 多核开发质检、Tier 2 双版本 Python + 冷装 wheel）
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 0 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/fast_verify.py --tier 1 --json

# 2. 或按模块独立运行核心单测、归档实验室单测、跨语言一致性、零隐私与文档版本对齐门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s contrib/labs/tests -v
PYTHONDONTWRITEBYTECODE=1 python3 -B conformance/run_oracle.py
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/privacy_lint.py --root . --json
PYTHONDONTWRITEBYTECODE=1 python3 -B python/03_guards/doc_parity_lint.py --root . --json
```

- 版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。
- 客户端无关钩子协议与适配器指南见 [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)。
- 欢迎提交 Issue、讨论与 Pull Request，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- Python 代码基于 [MIT License](LICENSE) 发布。Rust 工作区的 Cargo 清单声明 Apache-2.0。
