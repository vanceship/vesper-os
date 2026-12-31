# VesperOS

[![CI](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml/badge.svg)](https://github.com/vanceship/vesper-os/actions/workflows/ci.yml)

`v2.1.0` · `100% Python 标准库` · `运行与构建双零依赖` · `宿主无关` · `本地优先` · `MIT 许可` · [变更日志](CHANGELOG.md) · [English](README.md) | 简体中文

> 10 秒零写入做完 **Context X-Ray 上下文体检**（`vesper xray --share --svg card.svg`），用 **100% 无损记忆瘦身与冲突安全撤回**（`vesper slim memory MEMORY.md --plan|--apply` + `vesper slim undo`）清理臃肿 `MEMORY.md`，并为 Claude Code、Codex、Cursor、Antigravity 或任意智能体客户端（`--protocol generic` + `vesper activate --preset recommended` / `vesper harden` / `vesper audit`）装上零依赖确定性物理护栏、**G8 零代码执行（Zero-ACE）声明式 IR 运行时拦截**与**省 Token 提示词转代码棘轮**。

```sh
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v2.1.0
# 1. 10 秒零写入上下文体检 + 脱敏暗色 SVG 卡片：
vesper xray . --share --svg context_card.svg
# 2. 100% 无损记忆瘦身（默认 --plan 只读预览、SHA-256 字节守恒证明、冲突安全撤回）：
vesper slim memory MEMORY.md --plan
vesper slim memory MEMORY.md --apply
vesper slim undo --latest
# 3. 校验策略、激活 13 命令写垫片预设（含内联 SHA 漂移门禁）、可逆加固并一次性审计：
vesper policy validate .vesper/protected_paths.json --json
vesper activate --preset recommended --policy .vesper/protected_paths.json --mode interactive --json
vesper harden --level immutable --json && vesper audit --json
# 4. 扫描中英提示词或纯规格入库并经显式授权晋升至 G8 运行时生效：
vesper rules scan AGENTS.md --json
vesper rules apply --spec specs/no_env.json --no-source --repo . --ledger .vesper/rule_ledger.json --receipt-out /tmp/r.json --json
vesper rules promote --ledger .vesper/rule_ledger.json --rule-id RULE-FORBID-PATH-001 --gate-receipt /tmp/r.json --json
```

![VesperOS 架构图](docs/architecture-16x9.png)

<details>
<summary>竖版架构图（3:4）</summary>

<p align="center">
  <img src="docs/architecture-3x4.png" alt="VesperOS 竖版架构图" width="600">
</p>

</details>

---

## 10 秒上下文体检与无损记忆瘦身（`v2.1.0`）

在动手改提示词或叠加规则前，先看清第 0 轮究竟加载了多少字节，再把臃肿的 `MEMORY.md` 零损失拆到冷文件：

1. **零写入 Context X-Ray（`vesper xray`）**：全程只读、完全离线（零网络标准库导入，严格跳过 `.env`/密钥/`.ssh`/`.aws`）。将**精确磁盘字节**（`CLAUDE.md`、`AGENTS.md`、`.cursorrules`、`.cursor/rules/*.mdc`、`GEMINI.md`、`SOUL.md`、`MEMORY.md`、按 `realpath` 软链去重并识别 `disable-model-invocation` 的 `SKILL.md`、仅读服务名键的 MCP 列表）、**启发式 Token 估算**、**可选本地 Claude Code / Codex JSONL 数值遥测**（无日志时如实标 `billed_tokens: "unavailable"`）与**可回收预览**（0–100 评分与 `A+`–`F` 分级、重复规则、KV-Cache 破坏项、断链指针）严格分账；`--share` 自动剥离全部路径/用户名/仓名，`--svg card.svg [--svg-aspect 16:9|4:5]` 生成脱敏暗色 SVG 卡片。
2. **100% 无损记忆瘦身（`vesper slim`）**：默认 `--plan` 只读预览，支持日期列表与 `## 章节` 两种 `MEMORY.md` 结构；自动锁死 `<!-- vesper:pin -->`、`[PIN]` 及中英文硬红线规则不外迁；`--apply` 先将非固定条目原字节写入 `memory/offloaded_*.md` 并从磁盘回读校验 SHA-256 守恒后再原子替换 `MEMORY.md`，写入 `0700`/`0600` 事务日志；`vesper slim undo --latest` 若检测到事后人工编辑则拒签保护（`CONFLICT_POST_EDIT`），干净状态或 `--force` 下按精确原字节恢复。当 G5 预算棘轮拦截 `MEMORY.md` 写入时，拒签契约自动附带 `suggested_command: "vesper slim memory <target> --plan"`。

```sh
# 零写入诊断启动上下文税并生成可公开分享的 16:9 SVG 卡片
vesper xray . --share --svg context_card.svg

# 只读预览瘦身方案与 diff
vesper slim memory MEMORY.md --target-bytes 3500 --plan

# 原子执行无损外迁（先验冷文件 SHA-256 守恒再替换 MEMORY.md）
vesper slim memory MEMORY.md --target-bytes 3500 --apply

# 查看事务状态或无损撤回
vesper slim status --json
vesper slim undo --latest
```

---

## 省 Token 提示词转代码棘轮（30 秒完整闭环）

写在 `AGENTS.md`、`CLAUDE.md`、`SOUL.md`、`MEMORY.md` 或 `SKILL.md` 里的每一个字节，每轮对话都在重复烧 Token；而且把 1 个大文件拆成 10 个互相引用的小 Markdown 文件依然会让加载闭包膨胀。VesperOS `v1.7.0` 提供 100% 零 LLM、纯标准库棘轮，永久压缩提示词且绝不丢失任何规则：

1. **3×4 只减不增棘轮拦截膨胀（`[G5:PROMPT_BUDGET_EXCEEDED]`）**：在 `.vesper/protected_paths.json` 中配置 `prompt_budgets`（支持仓内相对路径与全局绝对/`~/` 路径）与 `prompt_closure_budget`（可选 `allow_flat_rewrite` 仅对 `O == B` 生效、`closure_scan_roots` 约束 `**` 遍历边界）。严格按 3×4 真值表与显式裁决枚举驱动：无变化空写与**严格瘦身写入（`new_bytes < old_bytes`）**三态全放行（零死锁），增肥、超标等长改写或拆到 `[sub](./sub.md)` / `@./sub.md` / `include: sub.md` 关联文件均被拒签并附带机器可读 JSON 编译契约；熔断状态默认隔离至 XDG 状态目录并自动纳入 G6 防自毁保护，连续拒签超限触发 2-Bounce 熔断（`COOLDOWN_DEFER`）。
2. **规则守恒锁防偷删（`[G5:RULE_EVAPORATION_BLOCKED]`）**：账本追踪的机械规则在校验器未达 `status: "verified"`（磁盘 SHA-256 与测试齐备）前禁止从提示词中删除，除非提供匹配精确目标字节 SHA-256 的离线签名 `retire_prompt_rule` G6 解锁信封；标记 `protected_judgment: true` 的核心判断类文案同样受守恒锁保护。
3. **一条龙管线（`scan -> compile -> mutate -> verify -> gate -> shrink -> report`）**：

```sh
# 1. 扫描臃肿提示词，拆分为机械规则（可转代码）与主观判断（保留文案）
vesper rules scan AGENTS.md --repo . --json

# 2. 将声明式机械规格编译为 0-Token Python 标准库校验器 + 独立 unittest 套件
vesper rules compile --spec specs/no_env.json --rule-id RULE-001 \
  --validator-out validators/check_no_env.py --test-out tests/test_check_no_env.py \
  --source-file AGENTS.md --line-start 4 --line-end 5 --repo . --json

# 3. 纯标准库 AST 空壳检查 + 单点变异测试（默认杀死率 >= 80%）
vesper rules mutate --validator validators/check_no_env.py --test tests/test_check_no_env.py --min-score 0.80 --repo . --json

# 4. 漂移 + AST 变异 + 防篡改测试统一门禁（默认 HOLD / NO-AUTO-MERGE）
vesper rules gate --ledger .vesper/rule_ledger.json --repo . --mode unattended --json

# 5. 安全瘦身 AGENTS.md（棘轮放行严格变小！）并量化真实节省字节与 Token 估算
vesper rules report --ledger .vesper/rule_ledger.json --baseline-bytes 8192 --repo . --json
```

完整操作指南见 [`06_playbooks/prompt_to_code_extraction.md`](06_playbooks/prompt_to_code_extraction.md)。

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
| **`redline_guard`** | `03_guards/redline_guard.py`（`_redline_ast.py`、`_redline_crypto.py`、`_redline_policy.py`、`_redline_prompt_budget.py`、`_redline_g8.py`、`_redline_write_targets.py`、`hardening_manager.py`） | G1–G8 + `Stop` 反推锅生命周期门禁；按需惰性加载 **G8 零代码执行（Zero-ACE）声明式 IR 运行时引擎**（`_redline_g8.py`，仅评估已晋升 `verified` 纯数据 IR，永不运行 `validators/*.py`）、**13 命令写目标与 Zip-Slip 精确解析器**（`_redline_write_targets.py`，`os.walk == 0`）、**内联零 TOCTOU SHA 漂移门禁**（`defense_manifest.json`）、全防线自动 G6 自保、WAL 可逆 `vesper harden`/`unharden` 与无常驻进程 `vesper audit`；按需惰性加载 `shlex` + `ast` 静态分析器与**提示词闭包预算棘轮、规则守恒锁与 2-Bounce 熔断器**；G6 强制 `ssh-ed25519` / `hmac-sha256` 验签；原生三协议兼容 **Claude Code Hooks**、**Antigravity** 与 **`--protocol generic`**（详见 [钩子协议与适配器指南](docs/HOOK_PROTOCOL.md)）；良性只读快路径 `-B -S` 冷启动保持 **`<= 19.0 ms`**。 |
| **`heal_arbiter`** | `03_guards/heal_arbiter.py` | 独立临时 `git worktree` 四关建设性自愈裁决（`基线必败 -> 补丁转绿 -> 回归全绿 -> 回退重现`），内置**防篡改测试集 `immutable_paths` 门禁**（仲裁器级 `--immutable-path` 与 `finding.immutable_paths` 取并集，在执行 `verify_cmd` 前双重校验补丁改动路径，触碰即 `REJECTED` / `PATCH_TOUCHES_IMMUTABLE`），并自动探测平台原生无网 + 凭证目录禁写沙盒（**macOS Seatbelt `sandbox-exec`** 与 **Linux `bubblewrap` (`bwrap`)**）；无人值守模式下沙盒探测失败默认 **fail-closed**（`--sandbox-fallback auto\|fail-closed\|allow-unsafe`、`--mode auto\|interactive\|unattended`、`--runner auto\|seatbelt\|bwrap\|srt`、`--allow-network`）。 |
| **`event_kernel`** | `02_kernel/event_kernel.py` | $0 确定性传感器/钩子滴答调度器，内置冷却、指纹去重与批量聚合；静默期严格 `should_wake=false`（零闲置 LLM 消耗），唤醒载荷硬压 `<= 500 B` UTF-8，配套 `vesper emit-timer` 生成 `launchd` / `systemd` 模板。 |
| **`undo_journal`** | `03_guards/undo_journal.py` | macOS APFS `cp -c`（跨卷/Linux 自动降级 `copy2`）10 分钟 TTL 瞬时撤回日志与 SHA-256 校验恢复，内置 **30 天同卷墓碑删除模式**（6 道硬锁：`ephemeral_roots` 默认拒绝、主权数据与 `.vesper-keep` 硬阻断、同卷 `st_dev` 强校验、软链与路径穿越拦截、先 `fsync` 写前账本再原子改名、恢复碰撞拒绝覆盖）；`GitVcsUndoAdapter` 严格分离只读 `verify_checkpoint()` 与显式 `restore_checkpoint(paths=..., force=...)`。 |
| **`evolution_guard`** | `03_guards/evolution_guard.py` | 离线确定性自进化护栏 4 道硬刹车：宿主注入异构多厂商会诊回执校验、核心热路径冻结锁（单次签名解锁信封 + SQLite WAL 一次性 Nonce 账本防重放）、规范目标指纹 SQLite 防死循环熔断器（连败 2 次强制熔断）以及 1 卡 3 行晨报摘要（默认 `HOLD / NO-AUTO-MERGE`）。 |

### `02_kernel/` 与 `03_guards/` 同仓内置底座

- `02_kernel/constitution_compiler.py`：单源 JSON 宪法编译器，带硬字节预算与 1 字节漂移校验。
- `02_kernel/fast_scan_cache.py`：SQLite WAL 内容寻址增量扫描缓存，内置同字节同 mtime 反假绿探针。
- `02_kernel/brain_db.py` 与 `02_kernel/compiler_6op.py`：SQLite WAL 单库账本与 6 算子确定性编译管线。
- `03_guards/privacy_lint.py`：第 0 天零隐私扫描门禁，拦截个人路径、密钥特征及可选外置明文 / SHA-256 黑名单。
- `03_guards/escalation_triage.py`：G7 人类注意力防火墙，将例行自愈与伪装红灯上报挡回给协调者。
- `02_kernel/adapters.py`：`GitVcsUndoAdapter`、`MacOsSandboxExecRunner`、Linux `BubblewrapSandboxRunner`、`default_sandbox_runner()`、`SrtSandboxRunnerAdapter` 以及纯标准库容器 cgroup v2/v1 与宿主机内存并发预算器（`recommended_max_workers`）。
- `pyproject.toml`：100% 纯标准库 PEP 517/660 构建后端，零构建依赖、零运行时依赖。

---

## 实验性 / 个人实验室扩展与诚实边界

以下模块作为个人实验室原型或预留插槽同仓保存，与核心王牌四件套明确分层：

- **`05_engines/rule_crystallizer.py`、`05_engines/mutation_tester.py` 与 `06_playbooks/prompt_to_code_extraction.md`**：零 LLM 确定性提示词转代码扫描器、6 类声明式编译器、纯标准库 AST 空壳检查与单点变异测试器（`>= 80%` 杀死率门禁）、漂移核验与省 Token 报告器（`vesper rules {scan,compile,mutate,verify,gate,report,hash-slice}`），检测 1 字节 `SOURCE_LINE_DRIFT` 与 `VALIDATOR_CODE_DRIFT`、显式保留 `non_codifiable_reason` 不可代码化条目、在 `HealArbiter` 中强制将 `test_paths` 锁为 `immutable_paths`，并输出默认 `HOLD / NO-AUTO-MERGE` 的 1 卡 3 行晨报。
- **`05_engines/jit_crystallizer.py`**：独立单文件 SQLite WAL（`0600`）JIT 增量结晶引擎（`vesper jit {observe,promote,check,deopt,run,status}`），支持连续 `>=2` 次成功自动升格、0-Token 严格哈希回执复用与失败自动 `DEOPT_FALLBACK` + 免疫库入库。
- **`05_engines/tournament_arena.py`**：独立离线 APFS CoW（`cp -cR` / 禁软链 `copytree` 降级）“2 写 2 判官 + 免疫库” 机器裁决竞技场（`vesper tournament {run,immunity-list,immunity-add}`）。
- **`04_cockpit/intent_compiler.py`**：确定性规则路由原型（当前面向中文关键词/规则，非通用多语种 NLU 模型）。
- **`05_engines/knowledge_graph.py`**：轻量 SQLite FTS5 本地 Markdown 索引与 1 跳召回（不含向量库或图数据库）。
- **`05_engines/nightwatch_racer.py`**：5 路盲赛马调度器，支持 `ProcessPoolExecutor` 子进程隔离与单路超时 `SIGKILL` / 崩溃隔离（不可 pickle 闭包回退至 `inprocess_fallback`）。
- **`JjVcsUndoAdapter`**（`02_kernel/adapters.py`）：实验预留插槽（方法抛出 `NotImplementedError`）。

### 生产密钥隔离、脚本分析边界与沙盒提示

- **静态分析边界与 `guarded_script_patterns`**：内联 `python -c`、Heredoc、Here-String 与字面管道由 `redline_guard.py` 静态解析；磁盘上的外置脚本文件**不会**在运行时被动态追踪。在 `.vesper/protected_paths.json` 中声明 `guarded_script_patterns` 后，交互模式下触发 `ask`/`force_ask` 确认，无人值守模式下直接 `deny`，除非持有匹配脚本文件精确 SHA-256 字节的已签名 `run_guarded_script` G6 解锁信封。
- **命令垫片边界（`vesper install-shims`）**：生成的 POSIX 垫片仅拦截经由 `PATH` 解析的命令调用，不拦截绝对路径（如 `/bin/rm`）或进程内系统调用（如 Python `os.remove()`）。
- **G6 解锁密钥与自定义受保护路径**：生产环境强烈建议优先采用非对称 `ssh-ed25519`（人工离线私钥签发），避免在共享环境中仅依赖 HMAC 对称密钥。工作区 `<cwd>/.vesper/protected_paths.json`（或 `VESPER_PROTECTED_PATHS_FILE`）严格遵循**仅叠加不削弱、策略文件自身受保护、损坏/软链/超限即 fail-closed（`[G6:PROTECTED_PATHS_POLICY_INVALID]`）** 铁律。
- **HealArbiter 沙盒实测探测与无人值守 Fail-Closed**：`HealArbiter` 自动选择 `MacOsSandboxExecRunner`（macOS）或 `BubblewrapSandboxRunner`（Linux）并做缓存实测探测。在**无人值守模式**（`--mode unattended` 或 `VESPER_RUN_MODE=unattended`）下，若实测探测失败（如嵌套 `sandbox-exec rc=71` 或缺少 Linux `bwrap`/userns），`--sandbox-fallback auto` 会直接 **fail-closed** 拒跑；显式传 `--sandbox-fallback fail-closed` 可全模式强制拒跑，或传 `--sandbox-fallback allow-unsafe` / `--allow-network` 显式放行。
- **容器内存感知防 OOM**：`02_kernel/adapters.py` 读取 Linux cgroup v2（`memory.max`）/ v1（`memory.limit_in_bytes`）与宿主机物理内存，`nightwatch_racer` 默认按 `recommended_max_workers` 安全限流，`vesper doctor --json` 如实汇报平台沙盒与并发预算。

### 发布宿主机（macOS）显式未实测边界

以下宿主配置已由 GitHub Actions Linux CI（`ubuntu-latest`）覆盖或在本地 macOS 发布宿主机上保持显式未实测声明：

- Linux `systemd`（`systemd-analyze verify`）与 `BubblewrapSandboxRunner` 探测在 GitHub Actions `ubuntu-latest` CI 中运行；真实 Linux 内核 `bwrap --unshare-net` 执行需宿主机/容器允许非特权用户命名空间（本地 macOS 发布机通过 mock 探测与 argv 契约单测验证 `BubblewrapSandboxRunner`）。
- 上游真实 `anthropics/sandbox-runtime`（`srt`）二进制联动。
- 返回 `rc=71` 的受限嵌套沙盒容器实机环境。
- 真实 Claude Code 宿主会话实时挂载联调。

---

## 零依赖安装（uv / pipx / 源码直跑）

构建（`requires = []`）与运行（`dependencies = []`）均为 100% 标准库。安装后文件严格隔离在独立命名空间 `vesper_os/` 下，确保 `vesper doctor` 仅扫描包内文件而非整个 `site-packages`。

```sh
# 方式 A：使用 uv 从 GitHub 安装锁定版本（零第三方依赖）
uv tool install --no-build-isolation git+https://github.com/vanceship/vesper-os.git@v2.1.0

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

## 1 分钟挂载护栏（Claude Code、Antigravity 与通用协议）

无需部署任何其他层级，即可独立启用 `redline_guard`。一条命令即可生成或安全合并 `PreToolUse` / `Stop` / `UserPromptSubmit` / `PreInvocation` 钩子配置（默认附带 `-B -S` 旗标实现 20 ms 内冷启动）。客户端无关协议与自定义适配器指南详见 [`docs/HOOK_PROTOCOL.md`](docs/HOOK_PROTOCOL.md)：

```sh
# 1. 预览生成的 Claude Code 钩子配置（绝不自动改写用户家目录）
vesper install-hooks --client claude-code --dry-run

# 2. 安全合并至目标 settings.json（原子替换并保留原有其他插件）
vesper install-hooks --client claude-code --output /path/to/settings.json

# 3. 输出客户端无关通用钩子描述 JSON（供 Cursor、Codex 或自定义编排器接入）
vesper install-hooks --client generic --dry-run

# 同样支持 Antigravity 钩子格式
vesper install-hooks --client antigravity --dry-run
```

如需在不改动内置宪法的前提下把项目敏感文件或高危外置脚本纳入 G6 加密锁保护，可在工作区放置 `.vesper/protected_paths.json`（或通过 `VESPER_PROTECTED_PATHS_FILE` 指定，契约见 `01_contracts/protected_paths.schema.json`）：

```json
{
  "schema_version": "1.0",
  "protected_paths": ["deploy/prod/k8s.yaml"],
  "protected_basenames": ["billing_rules.py"],
  "protected_dir_segments": ["migrations"],
  "protected_globs": ["**/*.tfstate"],
  "guarded_script_patterns": ["promote.py", "scripts/deploy_*.sh"]
}
```

对于不支持原生钩子 API 的客户端，可生成 fail-closed POSIX `PATH` 命令垫片（仅拦截 `PATH` 解析命令，不拦截 `/bin/rm` 或 `os.remove()`）：

```sh
vesper install-shims rm git --policy .vesper/protected_paths.json --mode unattended --output-dir /path/to/vesper-shims
export PATH="/path/to/vesper-shims:$PATH"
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
# 1. 一键体检与激活闭环校验（默认 ok: true 兼容干净 CI，--require-active 强制要求 ACTIVE）
vesper doctor --json
vesper doctor --require-active --json
vesper policy validate .vesper/protected_paths.json --json
vesper activate --policy .vesper/protected_paths.json --mode interactive --json
eval "$(vesper activate --print-env)"
vesper activate --dry-run --persist-hint
vesper deactivate --json

# 2. 五层端到端合成演练（生成零外链离线 cockpit.html）
vesper --state-dir /path/to/vesper-state nightwatch-demo --out /path/to/demo-output --json

# 3. 隔离 git worktree 四关建设性自愈裁决与防篡改测试锁（别名 `vesper heal`）
vesper heal --repo /path/to/target-repo --finding /path/to/finding.json --immutable-path "tests/**" --runner auto --sandbox-fallback auto --mode unattended --json

# 4. 10 分钟瞬时撤回日志
vesper --state-dir /path/to/vesper-state undo snapshot --target /path/to/draft.md --json
vesper --state-dir /path/to/vesper-state undo restore --action-id <ACTION_ID> --json

# 5. G7 人类注意力防火墙分诊与审计汇总
vesper triage --role worker --text "Completed routine schema backfill and offline checks, ready to verify" --json

# 6. 宪法漂移核验 / 千文件扫描缓存压测 / 单次事件滴答
vesper compile-rules --sample --dry-run --json
vesper scan-cache-bench --json
vesper --state-dir /path/to/vesper-state event-tick --json

# 7. 零 LLM 中英文提示词转代码棘轮管线与 fail-closed PATH 垫片
vesper rules scan AGENTS.md --repo . --json
vesper rules init-spec --kind forbid_path --output specs/rule.json --json
vesper rules apply --spec specs/rule.json --repo . --ledger rule_ledger.json --json
vesper rules compile --spec specs/rule.json --rule-id RULE-001 --validator-out validators/check.py --test-out tests/test_check.py --repo . --json
vesper rules mutate --validator validators/check.py --test tests/test_check.py --min-score 0.80 --repo . --json
vesper rules verify --ledger rule_ledger.json --repo . --json
vesper rules gate --ledger rule_ledger.json --repo . --mode unattended --json
vesper rules report --ledger rule_ledger.json --baseline-bytes 8192 --repo . --json
vesper rules hash-slice --file docs/POLICY.md --line-start 1 --line-end 10 --json
vesper install-shims rm git --dry-run

# 8. 独立引擎与自进化护栏（JIT 结晶 / 锦标赛竞技场 / 自进化刹车 / 30 天墓碑）
vesper --state-dir /path/to/vesper-state jit status --json
vesper --state-dir /path/to/vesper-state tournament immunity-list --json
vesper --state-dir /path/to/vesper-state evolve digest --crystallized 2 --wins 1 --silenced 3 --json
vesper --state-dir /path/to/vesper-state undo tombstone-list --json
```

---

## 目录地图

| 层级 | 目录 | 当前状态 |
| :--- | :--- | :--- |
| **护栏与仲裁（核心）** | `03_guards/` | `redline_guard`（`_redline_ast`、`_redline_crypto`、`_redline_g3`、`_redline_policy`、`_redline_prompt_budget`；三协议 `claude-code`/`antigravity`/`generic` + G3 递归删除分层与防逃逸 + 提示词闭包预算棘轮、规则守恒锁与 2-Bounce 熔断 + 自定义 G6 `protected_paths.json`、`guarded_script_patterns` 与 `scratch_roots` + Heredoc/Pipe + `shlex`/`ast` + G6 加密验签）、`activation_manager`（事务化 `vesper activate`/`deactivate` + 双态 `doctor --require-active` 覆盖率探测）、`shim_generator`（`vesper install-shims` 前置共享策略校验）、`heal_arbiter`（`immutable_paths` 防篡改测试门禁 + `patch_diff_path` 双基准诊断 + Seatbelt/bwrap/srt + 无人值守 fail-closed）、`undo_journal`（瞬时快照 + 30 天同卷墓碑）、`escalation_triage`、`evolution_guard`、`privacy_lint` |
| **契约与内核（核心）** | `01_contracts/`、`02_kernel/` | 10 份 JSON Schema（含 `hook_protocol`、`protected_paths`、`rule_ledger`、`jit_receipt`、`council`）、`adapters`（`GitVcsUndoAdapter`、`MacOsSandboxExecRunner`、`BubblewrapSandboxRunner`、`SrtSandboxRunnerAdapter`、容器 cgroup 内存预算器；`JjVcsUndoAdapter` 为实验预留）、`brain_db`、`compiler_6op`、`constitution_compiler`、`fast_scan_cache`、`event_kernel` |
| **规则事实源（核心）** | `00_constitution/` | 软件 + OS 双层红线事实源 `redlines.json`，受本地钩子与加密信封验签保护 |
| **驾驶舱（实验）** | `04_cockpit/` | 规则路由原型（`intent_compiler`）、7 行唯一决策卡与 `/usr/bin/say` 语音播报（`decision_card`）、零外链离线驾驶舱（`cockpit_ui`） |
| **引擎与剧本（实验）** | `05_engines/`、`06_playbooks/` | `rule_crystallizer`、`_rule_lexicon` 与 `mutation_tester`（`vesper rules {scan,init-spec,apply,compile,mutate,verify,gate,report,hash-slice}`）、`jit_crystallizer`、`tournament_arena`、SQLite FTS5 本地索引与 1 跳召回（`knowledge_graph`）、多进程 5 路盲赛马（`nightwatch_racer`）；`06_playbooks/prompt_to_code_extraction.md` |

---

## 本地验收、持续集成与贡献

GitHub Actions 在 `ubuntu-24.04` 上测试 Python `3.9`，在 `ubuntu-latest` 上测试 Python `3.11` 和 `3.12`。门禁覆盖全量单测、`privacy_lint`、`vesper doctor`、离线零依赖 wheel 安装、英文文档和 CLI 帮助，以及 Linux `systemd` 单元生成。详见 [CI 工作流](.github/workflows/ci.yml)。

```sh
# 1. 运行全量单元与红队回归测试（零 .pyc 残留）
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 2. 运行第 0 天零隐私扫描门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```

- 版本变更记录见 [CHANGELOG.md](CHANGELOG.md)。
- 客户端无关钩子协议与适配器指南见 [docs/HOOK_PROTOCOL.md](docs/HOOK_PROTOCOL.md)。
- 欢迎提交 Issue、讨论与 Pull Request，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 基于 [MIT License](LICENSE) 开源发布。
