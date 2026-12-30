# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v1.4.0` · `100% Python 标准库` · `运行与构建双零依赖` · `宿主无关` · `本地优先` · `MIT 许可` · [English](README.md) | 简体中文

> 10 秒为 Claude Code 或 Antigravity 装上零依赖确定性物理护栏——拦截 `python -c` / heredoc 偷读 `.env`，用离线 `ssh-ed25519` 密钥锁死 `CLAUDE.md` / `SOUL.md`，阻断未授权 `git push` 与高价模型漂移，并在回复推锅“请手动打开终端运行”时自动打回重做。

```sh
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git
vesper install-hooks --client claude-code --dry-run
```

![VesperOS 架构图](docs/architecture-16x9.png)

<details>
<summary>竖版架构图（3:4）</summary>

<p align="center">
  <img src="docs/architecture-3x4.png" alt="VesperOS 竖版架构图" width="600">
</p>

</details>

---

## 心智模型与定位

- **大模型**（Gemini / Claude / GPT）= **发动机**
- **本地智能体客户端 / 编排器**（Claude Code、Antigravity、Codex CLI 等）= **方向盘与车壳**
- **VesperOS** = 挂装在外层的 **ABS 防抱死刹车、安全气囊、行车记录仪与自动启停系统**

### 技术底座

- 严格只依赖 **操作系统（macOS / Linux）+ Git + Python 3.9+ 标准库**（`requires = []`，`dependencies = []`）。
- **不绑定 Antigravity、Orca 或任何单一厂商框架。** 上层客户端均作为可替换适配器通过 `HookProtocolAdapter` 接入。

### 适用人群（与不适用人群）

- **适合**：长期跑无人值守、夜间批处理或多车道本地 AI 编程工作流的独立开发者、重度效率玩家与极客——希望用硬确定性物理边界（而非提示词祈祷）守住红线。
- **不适合**：轻度网页聊天用户，或需要云端多租户企业级集群编排的平台团队。

---

## 核心王牌四件套（主干道）

| 模块 | 路径 | 确定性硬能力 |
| :--- | :--- | :--- |
| **`redline_guard`** | `03_guards/redline_guard.py`（`_redline_ast.py`、`_redline_crypto.py`） | G1–G7 + `Stop` 反推锅生命周期门禁；按需惰性加载 `shlex` + `ast` 静态分析器，封堵内联 `python -c`、Heredoc（`<<`/`<<-`）、Here-String（`<<<`）、输入重定向（`<`）及管道喂解释器（`printf \| python3`、`curl \| sh`、`base64 -d \| bash`、无人值守模式未知脚本管道）盲区；G6 强制 `ssh-ed25519` / `hmac-sha256` 加密信封验签；原生双协议兼容 **Claude Code Hooks** 与 **Antigravity**；`-B -S` 冷启动实测 **`~18.0 ms`**（`read_file`）与 **`~18.1 ms`**（`git status`），较 `v1.3.0`（~40–45 ms）提速逾 2 倍。 |
| **`heal_arbiter`** | `03_guards/heal_arbiter.py` | 独立临时 `git worktree` 四关建设性自愈裁决（`基线必败 -> 补丁转绿 -> 回归全绿 -> 回退重现`），默认自动探测无网 + 凭证目录禁写 Seatbelt 沙盒（`--sandbox-no-net` 强制 fail-closed，`--allow-network` 显式放行）。 |
| **`event_kernel`** | `02_kernel/event_kernel.py` | $0 确定性传感器/钩子滴答调度器，内置冷却、指纹去重与批量聚合；静默期严格 `should_wake=false`（零闲置 LLM 消耗），唤醒载荷硬压 `<= 500 B` UTF-8，配套 `vesper emit-timer` 生成 `launchd` / `systemd` 模板。 |
| **`undo_journal`** | `03_guards/undo_journal.py` | macOS APFS `cp -c`（跨卷/Linux 自动降级 `copy2`）10 分钟 TTL 瞬时撤回日志与 SHA-256 校验恢复，内置 **30 天同卷墓碑删除模式**（6 道硬锁：`ephemeral_roots` 默认拒绝、主权数据与 `.vesper-keep` 硬阻断、同卷 `st_dev` 强校验、软链与路径穿越拦截、先 `fsync` 写前账本再原子改名、恢复碰撞拒绝覆盖）；`GitVcsUndoAdapter` 严格分离只读 `verify_checkpoint()` 与显式 `restore_checkpoint(paths=..., force=...)`。 |
| **`evolution_guard`** | `03_guards/evolution_guard.py` | 离线确定性自进化护栏 4 道硬刹车：宿主注入异构多厂商会诊回执校验、核心热路径冻结锁（单次签名解锁信封 + SQLite WAL 一次性 Nonce 账本防重放）、规范目标指纹 SQLite 防死循环熔断器（连败 2 次强制熔断）以及 1 卡 3 行晨报摘要（默认 `HOLD / NO-AUTO-MERGE`）。 |

### `02_kernel/` 与 `03_guards/` 同仓内置底座

- `02_kernel/constitution_compiler.py`：单源 JSON 宪法编译器，带硬字节预算与 1 字节漂移校验。
- `02_kernel/fast_scan_cache.py`：SQLite WAL 内容寻址增量扫描缓存，内置同字节同 mtime 反假绿探针。
- `02_kernel/brain_db.py` 与 `02_kernel/compiler_6op.py`：SQLite WAL 单库账本与 6 算子确定性编译管线。
- `03_guards/privacy_lint.py`：第 0 天零隐私扫描门禁，拦截个人路径、密钥特征及可选外置明文 / SHA-256 黑名单。
- `03_guards/escalation_triage.py`：G7 人类注意力防火墙，将例行自愈与伪装红灯上报挡回给协调者。
- `02_kernel/adapters.py`：`GitVcsUndoAdapter`、`MacOsSandboxExecRunner` 与 `SrtSandboxRunnerAdapter`。
- `pyproject.toml`：100% 纯标准库 PEP 517/660 构建后端，零构建依赖、零运行时依赖。

---

## 实验性 / 个人实验室扩展与诚实边界

以下模块作为个人实验室原型或预留插槽同仓保存，与核心王牌四件套明确分层：

- **`05_engines/jit_crystallizer.py`**：独立单文件 SQLite WAL（`0600`）JIT 增量结晶引擎（`vesper jit {observe,promote,check,deopt,run,status}`），支持连续 `>=2` 次成功自动升格、0-Token 严格哈希回执复用与失败自动 `DEOPT_FALLBACK` + 免疫库入库。
- **`05_engines/tournament_arena.py`**：独立离线 APFS CoW（`cp -cR` / 禁软链 `copytree` 降级）“2 写 2 判官 + 免疫库” 机器裁决竞技场（`vesper tournament {run,immunity-list,immunity-add}`）。
- **`04_cockpit/intent_compiler.py`**：确定性规则路由原型（当前面向中文关键词/规则，非通用多语种 NLU 模型）。
- **`05_engines/knowledge_graph.py`**：轻量 SQLite FTS5 本地 Markdown 索引与 1 跳召回（不含向量库或图数据库）。
- **`05_engines/nightwatch_racer.py`**：5 路盲赛马调度器，支持 `ProcessPoolExecutor` 子进程隔离与单路超时 `SIGKILL` / 崩溃隔离（不可 pickle 闭包回退至 `inprocess_fallback`）。
- **`06_playbooks/`**：模板占位目录（尚未内置生产剧本）。
- **`JjVcsUndoAdapter`**（`02_kernel/adapters.py`）：实验预留插槽（方法抛出 `NotImplementedError`）。

### 生产密钥隔离与沙盒边界提示

- **G6 解锁密钥**：生产环境强烈建议优先采用非对称 `ssh-ed25519`（人工离线私钥签发），避免在共享环境中仅依赖 HMAC 对称密钥。
- **HealArbiter 沙盒自动探测**：`HealArbiter` 默认自动探测 `sandbox-exec`（在返回 `rc=71` 的嵌套沙盒或非 macOS 宿主机上会回退为联网执行）。如需严格 fail-closed 断网，请显式传入 `--sandbox-no-net`（或 `sandbox_no_net=True`）。

### 发布宿主机（macOS）显式未实测边界

以下宿主配置已由 GitHub Actions Linux CI（`ubuntu-latest`）覆盖或在本地 macOS 发布宿主机上保持显式未实测声明：

- Linux `systemd`（`systemd-analyze verify`）在 GitHub Actions `ubuntu-latest` CI 中验证；`bubblewrap`（`bwrap`）暂未内置封装。
- 上游真实 `anthropics/sandbox-runtime`（`srt`）二进制联动。
- 返回 `rc=71` 的受限嵌套沙盒容器实机环境。
- 真实 Claude Code 宿主会话实时挂载联调。

---

## 零依赖安装（uv / pipx / 源码直跑）

构建（`requires = []`）与运行（`dependencies = []`）均为 100% 标准库。安装后文件严格隔离在独立命名空间 `vesper_os/` 下，确保 `vesper doctor` 仅扫描包内文件而非整个 `site-packages`。

```sh
# 方式 A：使用 uv 直接从 GitHub 安装（零第三方依赖）
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git

# 方式 B：克隆后离线使用 uv 或 pipx 安装
git clone https://github.com/vanceship/vesper-os.git
cd vesper-os
uv tool install --no-build-isolation .
# 或：
pipx install --pip-args="--no-build-isolation --no-deps" .

# 方式 C：源码直跑（仅需 Python 3.9+ 与 Git）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py doctor --json
```

---

## 1 分钟挂载护栏（Claude Code 与 Antigravity）

无需部署任何其他层级，即可独立启用 `redline_guard`。一条命令即可生成或安全合并 `PreToolUse` / `Stop` / `UserPromptSubmit` 钩子配置（默认附带 `-B -S` 旗标实现 20 ms 内冷启动）：

```sh
# 1. 预览生成的 Claude Code 钩子配置（绝不自动改写用户家目录）
vesper install-hooks --client claude-code --dry-run

# 2. 安全合并至目标 settings.json（原子替换并保留原有其他插件）
vesper install-hooks --client claude-code --output /path/to/settings.json

# 同样支持 Antigravity 钩子格式
vesper install-hooks --client antigravity --dry-run
```

仓库内 `03_guards/redline_guard_hooks.json` 亦保留参考模板。离线签发 G6 受保护路径解锁信封示例：

```sh
# SSH Ed25519 离线签名（生产推荐，调用宿主机 ssh-keygen -Y sign）
vesper sign-envelope --input ./draft_envelope.json --alg ssh-ed25519 --key-id human-ops --key-file /path/to/id_ed25519 --output ./signed_envelope.json

# HMAC-SHA256 离线签名（从环境变量 VESPER_ENVELOPE_HMAC_KEY 或 --key-file 读取，绝不回显密钥）
vesper sign-envelope --input ./draft_envelope.json --alg hmac-sha256 --key-id human-ops --output ./signed_envelope.json
```

---

## 零闲置定时模板（`vesper emit-timer`）

一键渲染 macOS `launchd`（`.plist`）或 Linux `systemd`（`.service` + `.timer`）定时模板，按周期执行 `event-tick` 且仅在高信号时唤醒大模型（绝不自动写入 `~/Library/LaunchAgents` 或 `/etc/systemd/`）：

```sh
# 输出 macOS launchd plist 到标准输出（或指定 --output /path/to/local.vesper.event-tick.plist）
vesper emit-timer --target launchd --interval 300 --state-dir /path/to/vesper-state

# 将 Linux systemd .service 与 .timer 写入目标目录
vesper emit-timer --target systemd --interval 300 --state-dir /path/to/vesper-state --output /path/to/units_dir
```

---

## 常用 CLI 速查

```sh
# 1. 一键体检（隐私门禁 + SQLite FTS5 + 红线护栏自测 + 内核自检 + 适配器探测）
vesper doctor --json

# 2. 五层端到端合成演练（生成零外链离线 cockpit.html）
vesper --state-dir /path/to/vesper-state nightwatch-demo --out /path/to/demo-output --json

# 3. 隔离 git worktree 四关建设性自愈裁决
vesper arbitrate --repo /path/to/target-repo --finding /path/to/finding.json --json

# 4. 10 分钟瞬时撤回日志
vesper --state-dir /path/to/vesper-state undo snapshot --target /path/to/draft.md --json
vesper --state-dir /path/to/vesper-state undo restore --action-id <ACTION_ID> --json

# 5. G7 人类注意力防火墙分诊与审计汇总
vesper triage --role worker --text "Completed routine schema backfill and offline checks, ready to verify" --json

# 6. 宪法漂移核验 / 千文件扫描缓存压测 / 单次事件滴答
vesper compile-rules --sample --dry-run --json
vesper scan-cache-bench --json
vesper --state-dir /path/to/vesper-state event-tick --json

# 7. v1.4.0 独立引擎与自进化护栏（JIT 结晶 / 锦标赛竞技场 / 自进化刹车 / 30 天墓碑）
vesper --state-dir /path/to/vesper-state jit status --json
vesper --state-dir /path/to/vesper-state tournament immunity-list --json
vesper --state-dir /path/to/vesper-state evolve digest --crystallized 2 --wins 1 --silenced 3 --json
vesper --state-dir /path/to/vesper-state undo tombstone-list --json
```

---

## 目录地图

| 层级 | 目录 | 当前状态 |
| :--- | :--- | :--- |
| **护栏与仲裁（核心）** | `03_guards/` | `redline_guard`（`_redline_ast`、`_redline_crypto`；双协议 + Heredoc/Pipe + `shlex`/`ast` + G6 加密验签）、`heal_arbiter`、`undo_journal`（瞬时快照 + 30 天同卷墓碑）、`escalation_triage`、`evolution_guard`、`privacy_lint` |
| **契约与内核（核心）** | `01_contracts/`、`02_kernel/` | 7 份 JSON Schema（含 `jit_receipt`、`council`）、`adapters`（`GitVcsUndoAdapter`、`MacOsSandboxExecRunner`、`SrtSandboxRunnerAdapter`；`JjVcsUndoAdapter` 为实验预留）、`brain_db`、`compiler_6op`、`constitution_compiler`、`fast_scan_cache`、`event_kernel` |
| **规则事实源（核心）** | `00_constitution/` | 软件 + OS 双层红线事实源 `redlines.json`，受本地钩子与加密信封验签保护 |
| **驾驶舱（实验）** | `04_cockpit/` | 规则路由原型（`intent_compiler`）、7 行唯一决策卡与 `/usr/bin/say` 语音播报（`decision_card`）、零外链离线驾驶舱（`cockpit_ui`） |
| **引擎与剧本（实验）** | `05_engines/`、`06_playbooks/` | `jit_crystallizer`、`tournament_arena`、SQLite FTS5 本地索引与 1 跳召回（`knowledge_graph`）、多进程 5 路盲赛马（`nightwatch_racer`）；`06_playbooks/` 模板占位 |

---

## 本地验收、持续集成与贡献

GitHub Actions 持续集成覆盖 **`ubuntu-latest` 与 `macos-latest` × Python `3.9`、`3.11`、`3.12`**（`.github/workflows/ci.yml`），自动验证全量单测、`privacy_lint`、`vesper doctor`、离线零依赖 wheel 安装、英文文档/CLI 门禁以及 Linux `systemd` 单元生成。

```sh
# 1. 运行全量单元与红队回归测试（219 项测试，零 .pyc 残留）
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 2. 运行第 0 天零隐私扫描门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```

- 欢迎提交 Issue、讨论与 Pull Request，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 基于 [MIT License](LICENSE) 开源发布。
