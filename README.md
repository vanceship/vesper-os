# VesperOS（夜航）

> **终极北极星总目标**：「让人只做三件事——说目标、做审美、拍红灯；剩下 99% 的规划、执行、查错、修补、试错与沉淀交给夜航在暗夜与后台零摩擦跑完」

VesperOS（夜航）是一套面向高可靠自治智能体编排的本地优先（Local-First）操作系统内核与安全护栏底座。系统坚持**确定性门禁优先于概率性承诺**、**物理隔离优先于提示词约束**、**首日零隐私入仓**三大工程原则。

---

## 一、五层系统架构

| 层级 | 目录映射 | 核心职责 | 当前状态 |
| :--- | :--- | :--- | :--- |
| **1. 指挥层（Cockpit）** | `04_cockpit/` | 人类极简交互界面：目标下达、审美成果终审、红灯高危动作一锤定音 | 架构占位（Phase 5 落地） |
| **2. 隔离车道层（Isolated Lanes）** | `05_engines/`、`06_playbooks/` | 多智能体并发隔离工作区调度、声明式剧本（Playbook）驱动与无冲突合流 | 架构占位（Phase 2–5 落地） |
| **3. 加速自愈层（Self-Healing Guards）** | `03_guards/` | 首日零隐私门禁（`privacy_lint`）、建设性自愈四关仲裁器（`heal_arbiter`）、瞬时撤回与确定性授权信封（`undo_journal`） | **Phase 1 已落地** |
| **4. 单库事件总线层（Event Bus & Contracts）** | `01_contracts/`、`02_kernel/` | 跨层 JSON Schema 数据契约、VCS 与沙盒可插拔内核适配器、未来持久化事务事件流 | **Phase 1 契约与适配器已落地**（事件库 Phase 2 落地） |
| **5. 物理安全层（Physical Constitution）** | `00_constitution/` | 不可通过配置移除的红灯 5 线宪法核、OS 级断网/路径沙盒包裹、APFS `clonefile` 写时复制瞬时回滚 | **Phase 1 已落地** |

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

> **当前进度声明**：目前仓库**仅 Phase 1 核心安全护栏与内核抽象落地运行**；Phase 0 已完成顶层定标，Phase 2–5 均为规划路线图。

- **Phase 0｜宪法定标与边界确立（已完成）**
  确立北极星总目标、红灯 5 线不可变边界、首日零隐私硬铁律与五层解耦目录结构。
- **Phase 1｜安全内核与第一刀自愈底座（当前已落地）**
  - `00_constitution/redlines.json`：纯抽象红灯 5 线宪法定义；
  - `01_contracts/*.schema.json`：自愈发现（Finding）、授权信封（Envelope）与撤回清单（Undo）三大契约；
  - `02_kernel/adapters.py`：`VcsUndoAdapter` 与 `SandboxRunnerAdapter` 抽象接口及原生 `git` / macOS `sandbox-exec` 默认实现；
  - `03_guards/privacy_lint.py`：首日零隐私扫描门禁（拦截私人绝对路径、常见密钥/私钥头及外部明文/SHA-256 哈希词表）；
  - `03_guards/heal_arbiter.py`：「不带补丁的问题不算问题」四关确定性隔离 `git worktree` 裁决流水线；
  - `03_guards/undo_journal.py`：APFS `cp -c` 10 分钟瞬时撤回日志与 `MandateEnvelope` 确定性授权信封校验器。
- **Phase 2｜单库事件总线与持久化车道（规划路线图）**
  引入 SQLite 事件溯源表与 `dbos-transact-py`，打通长周期夜间任务队列、心跳看门狗与断点恢复。
- **Phase 3｜无冲突版本引擎与细粒度沙盒插拔（规划路线图）**
  在 `02_kernel/adapters.py` 上插拔接入 `jj-vcs/jj` 与 `anthropics/sandbox-runtime`，支持多智能体多车道并行修改自动合流。
- **Phase 4｜本地记忆图谱与离线遥测分析（规划路线图）**
  接入 `tobi/qmd`、`sqlite-vec` 与 `duckdb`，让每次自愈裁决与人工拍板自动沉淀为可检索的本地制度记忆。
- **Phase 5｜多模态夜航驾驶舱与剧本生态（规划路线图）**
  整合 `pydantic-ai` 与 `mlx-audio`，交付“说目标、做审美、拍红灯”完整指挥舱与标准化业务剧本库。

---

## 四、快速核验（纯标准库，零 `.pyc` 污染）

在仓库根目录（例如 `/path/to/workspace/vesper-os`）执行：

```sh
# 1. 运行全套单元测试、四关盲考自测与撤回/信封压测
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 2. 运行首日零隐私扫描门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```
