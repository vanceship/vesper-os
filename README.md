# VesperOS（夜航）

`v1.2.0` · `100% Python Stdlib` · `Zero External Dependencies` · `Local-First` · `MIT License`

> **终极北极星总目标**：「让人只做三件事——说目标、做审美、拍红灯；剩下 99% 的规划、执行、查错、修补、试错与沉淀交给夜航在暗夜与后台零摩擦跑完」

![VesperOS 夜航 v1.2 系统架构图](docs/architecture-16x9.png)

<details>
<summary>📱 手机竖屏大字报版本（3:4）</summary>

<p align="center">
  <img src="docs/architecture-3x4.png" alt="VesperOS 夜航 v1.2 竖版大字报" width="600">
</p>

</details>

VesperOS（夜航）是一套面向高可靠自治智能体编排的本地优先（Local-First）操作系统内核与安全护栏底座。系统坚持**确定性门禁优先于概率性承诺**、**物理隔离优先于提示词约束**、**首日零隐私入仓**三大工程原则。

---

## 3 分钟开箱体验（Quickstart）

无需 `pip install`、无需 Docker，只要有 **Python 3.10+** 与 **Git** 即可直接运行：

```sh
git clone https://github.com/vanceship/vesper-os.git
cd vesper-os

# 1. 一键环境健康自检（隐私门禁 + SQLite FTS5 + 红线攻防 + 适配器探测）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py doctor --json

# 2. 2 秒跑通五层闭环演示（生成零外链 cockpit.html；macOS 另附离线语音简报）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py nightwatch-demo --out ./demo_out --json

# 3. 跑全量单元测试与边界回归（120/120）
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v
```

---

## 一、五层系统架构

| 层级 | 目录映射 | 核心职责 | 当前状态 |
| :--- | :--- | :--- | :--- |
| **1. 指挥层（Cockpit）** | `04_cockpit/` | 人类极简交互界面：口语意图编译（`intent_compiler`）、7 行唯一决策卡与语音合成（`decision_card`）、无障碍零外链单页指挥舱（`cockpit_ui`） | **已落地** |
| **2. 隔离车道层（Isolated Lanes）** | `05_engines/`、`06_playbooks/` | 本地活体认知图谱（`knowledge_graph`）、5 路影子盲赛马与唯一推荐（`nightwatch_racer`）、声明式剧本驱动 | **核心引擎已落地** |
| **3. 加速自愈层（Self-Healing Guards）** | `03_guards/` | 首日零隐私门禁（`privacy_lint`）、建设性自愈四关仲裁器（`heal_arbiter`）、瞬时撤回与授权信封（`undo_journal`）、物理红线钩子 G1–G7（`redline_guard`）与人类注意力防火墙分流内核（`escalation_triage`） | **已落地** |
| **4. 单库事件总线层（Event Bus & Contracts）** | `01_contracts/`、`02_kernel/` | 跨层 JSON Schema 数据契约（含单源宪法契约）、VCS 与沙盒内核适配器（`adapters`）、SQLite WAL 单库总线（`brain_db`）、6 算子确定性编译器（`compiler_6op`）、V1.2 单源 JSON 宪法编译引擎（`constitution_compiler`）、防假绿内容寻址增量扫描缓存（`fast_scan_cache`）与零 LLM 空转统一事件调度内核（`event_kernel`） | **已落地（V1.2）** |
| **5. 物理安全层（Physical Constitution）** | `00_constitution/` | 不可通过配置移除的红灯 5 线宪法核、OS 级断网/路径沙盒包裹、APFS `clonefile` 写时复制瞬时回滚 | **已落地** |

---

## 二、开源乐高复用清单（Lego Stack）

VesperOS 拒绝重复造重型轮子。**Phase 1 内核与门禁坚持 100% Python 纯标准库零外部依赖**，确保安全底座永不腐烂；在后续演进阶段，通过 `02_kernel/adapters.py` 预留的抽象契约按需插拔以下开源组件：

| 开源组件 | 拟接入层级 | 复用定位与接口锚点 | 计划阶段 |
| :--- | :--- | :--- | :--- |
| **`jj-vcs/jj`** | 单库事件总线层 / 隔离车道层 | 对接 `VcsUndoAdapter`，提供无暂存区并发安全工作副本与 Operation Log 瞬时回滚 | Phase 3 |
| **`anthropics/sandbox-runtime`** (`srt`) | 物理安全层 | 对接 `SandboxRunnerAdapter`，提供细粒度文件系统读写白名单与网络域级进程沙盒 | Phase 3 |
| **`dbos-transact-py`** | 单库事件总线层 | 轻量级持久化工作流事务引擎，支撑暗夜长任务崩溃后零重复副作用断点续跑 | Phase 2 |
| **`tobi/qmd`** | 隔离车道层 / 经验库 | 本地 Markdown 结构化知识检索与上下文组装底座 | Phase 4 |
| **`sqlite-vec`** | 单库事件总线层 | 单文件 SQLite 原生向量检索扩展，零独立服务端支撑本地经验语义召回 | Phase 4 |
| **`duckdb`** | 单库事件总线层 / 指挥层 | 嵌入式列式分析引擎，用于大规模执行轨迹审计、耗时分布统计与离线回放 | Phase 4 |
| **`pydantic-ai`** | 隔离车道层 / 指挥层 | 强类型 Schema 约束的智能体推理与工具调用编排框架 | Phase 5 |
| **`mlx-audio`** | 指挥层 | Apple Silicon 本地低延迟语音输入转写与晨间简报播报引擎 | Phase 5 |

---

## 三、Phase 0–5 演进路线图

> **当前进度声明**：目前仓库已完成 V1.0 五层纯标准库核心内核、V1.1 G7 人类注意力防火墙及 **V1.2「零文字·零文件」通用内核**（单源 JSON 宪法编译引擎、SQLite WAL 防假绿增量扫描缓存、零 LLM 空转统一事件调度内核）与统一总入口 `vesper.py` 贯通落地，第三方重型开源扩展适配器保持按需插拔。

- **Phase 0｜宪法定标与边界确立（已完成）**
  确立北极星总目标、红灯 5 线不可变边界、首日零隐私硬铁律与五层解耦目录结构。
- **Phase 1｜安全内核与第一刀自愈底座（当前已落地）**
  - `00_constitution/redlines.json`：纯抽象红灯 5 线宪法定义；
  - `01_contracts/*.schema.json`：自愈发现（Finding）、授权信封（Envelope）与撤回清单（Undo）三大契约；
  - `02_kernel/adapters.py`：`VcsUndoAdapter` 与 `SandboxRunnerAdapter` 抽象接口及原生 `git` / macOS `sandbox-exec` 默认实现；
  - `03_guards/privacy_lint.py`：首日零隐私扫描门禁（拦截私人绝对路径、常见密钥/私钥头及外部明文/SHA-256 哈希词表）；
  - `03_guards/heal_arbiter.py`：「不带补丁的问题不算问题」四关确定性隔离 `git worktree` 裁决流水线；
  - `03_guards/undo_journal.py`：APFS `cp -c` 10 分钟瞬时撤回日志与 `MandateEnvelope` 确定性授权信封校验器；
  - **V1.1 新增 `G7: Human-Attention Firewall`（人类注意力防火墙）**：G1–G6 防止智能体闯祸，G7（`03_guards/escalation_triage.py` + `01_contracts/triage.schema.json` + `redline_guard.py` G7 物理闸门）防止 worker 拿日常自愈（schema/列名兼容、离线回填、常规检查升级、干净态重试、工具小版本升级、缓存/连接排障）或无合法 `[RED-1..5]` 标签的琐事打扰人类；支持伪装贴标复核、外挂 JSON 策略文件（`--policy` / `VESPER_TRIAGE_POLICY`，坏策略 fail-closed）、脱敏 JSONL 审计账本及指挥舱 `attention_shield_summary` 静默汇总。
  - **V1.2 新增「零文字·零文件」通用内核（100% Python 纯标准库）**：
    - `01_contracts/constitution.schema.json` + `02_kernel/constitution_compiler.py`：单源 JSON 宪法编译引擎，确定性渲染多端极薄规则壳与多角色身份卡，强制每壳最大 UTF-8 字节硬阈值（超限 fail-closed），产出确定性 SHA-256 `manifest.json`，并提供 1 字节漂移/缺失/多余未受管文件检测（`--verify`）与 `--dry-run` 沙盒编译；
    - `02_kernel/fast_scan_cache.py`：防假绿 SQLite WAL 内容寻址增量扫描缓存引擎，校验键完整涵盖 `(rel_path, size, mtime_ns, content_sha256, rules_fingerprint)`，自动拦截改写、同大小同 mtime 改写、截断、删除与规则指纹升级 5 类失效，内置 1,000 文件交错压测（热扫提速 >50× 且 100% 输出一致）；
    - `02_kernel/event_kernel.py`：零 LLM 空转统一事件调度内核，支持确定性只读传感器回调与命令行钩子，内置冷却窗、指纹去重与窗口批量聚合，无高信号严格零唤醒（`should_wake=False`），高信号输出严格 `<=500 B`（UTF-8）精炼负载并持久化状态至既有 `brain.db`（完全兼容 V1.0/V1.1 既有 6 表）。
- **Phase 2｜单库事件总线与持久化车道（规划路线图）**
  引入 SQLite 事件溯源表与 `dbos-transact-py`，打通长周期夜间任务队列、心跳看门狗与断点恢复。
- **Phase 3｜无冲突版本引擎与细粒度沙盒插拔（规划路线图）**
  在 `02_kernel/adapters.py` 上插拔接入 `jj-vcs/jj` 与 `anthropics/sandbox-runtime`，支持多智能体多车道并行修改自动合流。
- **Phase 4｜本地记忆图谱与离线遥测分析（规划路线图）**
  接入 `tobi/qmd`、`sqlite-vec` 与 `duckdb`，让每次自愈裁决与人工拍板自动沉淀为可检索的本地制度记忆。
- **Phase 5｜多模态夜航驾驶舱与剧本生态（规划路线图）**
  整合 `pydantic-ai` 与 `mlx-audio`，交付“说目标、做审美、拍红灯”完整指挥舱与标准化业务剧本库。

---

## 四、快速上手（`vesper.py` CLI）

`vesper.py` 为 100% Python 纯标准库统一总入口，默认将运行时状态隔离至 `$VESPER_STATE_DIR` 或系统临时目录，确保代码仓零状态污染与零 `.pyc` 残留。

在仓库根目录（例如 `/path/to/workspace/vesper-os`）执行：

```sh
# 1. 一键环境健康自检（隐私门禁 + SQLite FTS5 + 红线攻防自检 + 适配器探测）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py doctor --json

# 2. 初始化 WAL 单库 brain.db 并只读索引 Markdown 知识原子目录
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state init-db --json
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state index-atoms --dir /path/to/markdown-atoms --json

# 3. 编译一句话口语意图 → 自动递送 Top 3 知识原子(<=600B) → 输出 7 行唯一决策卡（可选 --speak 合成 .aiff 语音）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state intent "汇总本周运营周报指标并生成本地复盘草稿，不要外发"

# 4. 10 分钟瞬时撤回快照与四关建设性自愈仲裁
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state undo snapshot --target /path/to/draft.md --json
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state undo list --json
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py arbitrate --repo /path/to/target-repo --finding /path/to/finding.json --json

# 5. 一键串联全 5 层合成端到端夜航闭环（产出唯一胜出简报、cockpit.html 与 brief.aiff）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state nightwatch-demo --out /path/to/demo-output --json

# 6. 查看全局 5 层模块齐备度、6 表水位、撤回窗口与急停状态
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state status --json

# 7. G7 人类注意力防火墙：分流判定上报文本（支持 --policy 外挂 JSON 策略）与 24h 脱敏审计汇总
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py triage --role worker --text "已完成 schema 兼容和离线回填，请确认" --json
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state triage --audit-summary --since-hours 24 --json

# 8. V1.2 单源 JSON 宪法编译、沙盒落盘与 1 字节漂移校验
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py compile-rules --sample --dry-run --json
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py compile-rules --sample --out /path/to/sandbox-out --json
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py compile-rules --verify /path/to/sandbox-out --sample --json

# 9. V1.2 SQLite WAL 防假绿增量扫描缓存 1,000 文件交错压测（>50x 热扫提速）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py scan-cache-bench --json

# 10. V1.2 零 LLM 空转统一事件调度内核单次脉冲（无高信号返回 should_wake=false）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py --state-dir /path/to/vesper-state event-tick --json
```

---

## 五、快速核验（纯标准库，零 `.pyc` 污染）

在仓库根目录（例如 `/path/to/workspace/vesper-os`）执行：

```sh
# 1. 运行全套单元测试、四关盲考自测、撤回压测与 vesper.py 端到端活体总验收
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 2. 运行首日零隐私扫描门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```

---

## 六、参与共建与开源协议

- 欢迎提交 Issue、讨论或 Pull Request 一起迭代，详见 [参与共建指南（CONTRIBUTING.md）](CONTRIBUTING.md)。
- 本项目基于 [MIT License](LICENSE) 开源。
