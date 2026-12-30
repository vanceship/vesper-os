# VesperOS（夜航）

`v1.3.0` · `100% Python Stdlib` · `Zero Runtime & Build Dependencies` · `Local-First` · `MIT License`

> 面向自治智能体的**确定性安全护栏、四关自愈仲裁与零空转本地事件内核**——用确定性门禁与密码学验签替代提示词口头承诺，用纯标准库零依赖保证护栏底座可审计、可独立复用。

![VesperOS 夜航系统架构图](docs/architecture-16x9.png)

<details>
<summary>📱 手机竖屏架构图（3:4）</summary>

<p align="center">
  <img src="docs/architecture-3x4.png" alt="VesperOS 竖版架构图" width="600">
</p>

</details>

---

## 一、核心实战模块（v1.3.0）

| 模块 | 路径 | 核心能力 |
| :--- | :--- | :--- |
| **物理红线钩子 `redline_guard`** | `03_guards/redline_guard.py` | G1–G7 生命周期拦截；`shlex` 语义拆词 + `ast` 内联 Python 静态拦截（封死引号拆词、拆分旗标、`git -C/-c push`、`find -delete/-exec`、`python3 -c` 绕过）；G6 解锁强制 `hmac-sha256` / `ssh-ed25519` 密码学验签（fail-closed）；原生双协议支持 **Antigravity** 与 **Claude Code Hooks**；零硬编码本地模型名（通过 `VESPER_CODEX_MODEL` 配置） |
| **四关自愈仲裁 `heal_arbiter`** | `03_guards/heal_arbiter.py` | 一次性隔离 `git worktree` 内执行「基线必败 → 补丁转绿 → 回归全绿 → 反向回退必重现」四关实证；默认自动实探并开启断网 + 敏感家目录防写 Seatbelt 沙盒（`--allow-network` 可显式豁免，`--sandbox-no-net` 在宿主不支持时严格 fail-closed） |
| **零空转事件内核 `event_kernel`** | `02_kernel/event_kernel.py` | 纯标准库传感器/命令行钩子调度，内置冷却、去重与批聚合；无高信号严格零唤醒（`should_wake=false`），高信号输出严格 `<= 500 B` UTF-8 负载；支持生成 `launchd` `.plist` 与 `systemd` `.service/.timer` 模板（`vesper emit-timer`） |
| **瞬时撤回与信封 `undo_journal`** | `03_guards/undo_journal.py` | macOS APFS `cp -c`（跨卷自动回退 `copy2`）10 分钟 TTL 原子快照与 SHA-256 校验恢复；`GitVcsUndoAdapter` 严格区分只读 `verify_checkpoint` 与显式工作树 `restore_checkpoint`；`MandateEnvelope` 时间窗与内容哈希门禁 |
| **双零依赖工程底座** | `02_kernel/`、`03_guards/privacy_lint.py`、`pyproject.toml` | 单源 JSON 宪法编译与 1 字节漂移校验（`constitution_compiler`）；防假绿 SQLite WAL 增量扫描缓存（`fast_scan_cache`）；首日零隐私门禁（`privacy_lint`）；`SrtSandboxRunnerAdapter` 完整适配；纯 stdlib PEP 517/660 打包 |

### 诚实边界与未完成项声明

为了避免概念夸大，以下模块的当前真实状态明确标注如下：

- **`04_cockpit/intent_compiler.py`**：**确定性中文规则路由原型**（基于规则词表与句式切分，非通用多语种 NLU 模型）。
- **`05_engines/knowledge_graph.py`**：**SQLite FTS5 轻量本地索引与 1 跳召回**（适合轻量 Markdown 原子库，不含向量嵌入检索）。
- **`05_engines/nightwatch_racer.py`**：5 路盲赛马在 `parallel=True` 且使用子进程 `command` 赛道时支持真实 `ProcessPoolExecutor` 并行隔离；传入不可 pickle 的闭包/`lambda` 时会自动降级为串行并如实标注 `execution_mode: "inprocess_fallback"`。
- **`06_playbooks/`**：**模板与目录占位**，当前版本尚未内置生产级现成剧本。
- **`JjVcsUndoAdapter`**（`02_kernel/adapters.py`）：**未接入生产的实验性预留槽位**（调用其方法将抛出 `NotImplementedError`）。
- **G6 解锁信封密钥隔离**：生产环境强烈建议使用 `ssh-ed25519` 非对称公钥验签（私钥离线由人类持有，不与智能体同进程共享环境变量 HMAC 密钥）。
- **macOS `sandbox-exec` 与 `HealArbiter` 默认断网边界**：`HealArbiter` 默认采用自动实探模式——在支持 `sandbox-exec` 的非嵌套 macOS 宿主自动启用断网 + 敏感家目录防写，在受限嵌套沙盒（`rc=71`）或非 macOS 宿主会如实探测为不可用并降级为联网执行；若需严格 fail-closed 断网，必须显式传入 `--sandbox-no-net`（或在代码中传 `sandbox_no_net=True`）。

---

## 二、零依赖安装（uv / pipx / 直接源码运行）

构建期（`requires = []`）与运行期（`dependencies = []`）均 100% 零第三方依赖，打包进独立的 `vesper_os/` 包命名空间，安装后运行 `vesper doctor` 仅扫描包内文件，绝不扫描整个 `site-packages`。

```sh
git clone https://github.com/vanceship/vesper-os.git
cd vesper-os

# 方式 A：使用 uv 零隔离离线安装为全局命令
uv tool install --no-build-isolation .

# 方式 B：使用 pipx 零隔离安装
pipx install --pip-args="--no-build-isolation --no-deps" .

# 方式 C：不安装，直接源码运行（Python 3.9+ & Git）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py doctor --json
```

---

## 三、1 分钟独立接入 Claude Code Hooks

无需部署整套 VesperOS，只要一条命令即可为 **Claude Code** 生成（或安全合并）`PreToolUse` / `Stop` / `UserPromptSubmit` 红线拦截钩子：

```sh
# 1. 预览生成的 Claude Code hooks JSON（绝不自动改写用户家目录）
vesper install-hooks --client claude-code --dry-run

# 2. 确认无误后，安全合并写入指定的 settings.json（保留原有其他插件配置，原子替换）
vesper install-hooks --client claude-code --output /path/to/settings.json

# 同样支持 Antigravity 客户端格式
vesper install-hooks --client antigravity --dry-run
```

> 参考模板同时保留在 `03_guards/redline_guard_hooks.json`。需要离线签发 G6 受保护路径解锁信封时，使用：
> ```sh
> # HMAC-SHA256 离线签名（密钥从 VESPER_ENVELOPE_HMAC_KEY 或 --key-file 读取，绝不回显）
> vesper sign-envelope --input ./draft_envelope.json --alg hmac-sha256 --key-id human-ops --output ./signed_envelope.json
>
> # SSH Ed25519 离线签名（调用宿主 /usr/bin/ssh-keygen -Y sign）
> vesper sign-envelope --input ./draft_envelope.json --alg ssh-ed25519 --key-id human-ops --key-file /path/to/id_ed25519 --output ./signed_envelope.json
> ```

---

## 四、零空转定时脉冲模板（`vesper emit-timer`）

使用 `emit-timer` 生成 macOS `launchd`（`.plist`）或 Linux `systemd`（`.service` + `.timer`）调度配置，定时触发 `event-tick`，无高信号时零 LLM 唤醒（工具绝不自动写入 `~/Library/LaunchAgents` 或 `/etc/systemd/`）：

```sh
# 输出 macOS launchd plist 到 stdout（或传 --output /path/to/local.vesper.event-tick.plist）
vesper emit-timer --target launchd --interval 300 --state-dir /path/to/vesper-state

# 输出 Linux systemd .service + .timer（传 --output /path/to/dir 时自动写入双文件）
vesper emit-timer --target systemd --interval 300 --state-dir /path/to/vesper-state --output /path/to/units_dir
```

---

## 五、常用 CLI 命令速查

```sh
# 1. 一键环境健康自检（隐私门禁 + SQLite FTS5 + 红线攻防 + 内核自检 + 适配器实探）
vesper doctor --json

# 2. 五层闭环演练（生成零外链 cockpit.html；macOS 可选离线语音简报）
vesper --state-dir /path/to/vesper-state nightwatch-demo --out /path/to/demo-output --json

# 3. 四关建设性自愈仲裁（默认自动开启断网沙盒；可传 --allow-network 显式豁免或 --sandbox-no-net 强校验）
vesper arbitrate --repo /path/to/target-repo --finding /path/to/finding.json --json

# 4. 10 分钟瞬时撤回日志
vesper --state-dir /path/to/vesper-state undo snapshot --target /path/to/draft.md --json
vesper --state-dir /path/to/vesper-state undo restore --action-id <ACTION_ID> --json

# 5. G7 人类注意力防火墙分流与审计汇总
vesper triage --role worker --text "已完成 schema 兼容和离线回填，请确认" --json

# 6. 单源宪法编译与 1 字节漂移检验 / 1,000 文件增量扫描压测 / 事件脉冲
vesper compile-rules --sample --dry-run --json
vesper scan-cache-bench --json
vesper --state-dir /path/to/vesper-state event-tick --json
```

---

## 六、五层目录映射与开源扩展槽位

| 层级 | 目录映射 | 当前真实状态 |
| :--- | :--- | :--- |
| **1. 指挥层** | `04_cockpit/` | 规则路由原型（`intent_compiler`）、7 行决策卡与 `/usr/bin/say` 语音（`decision_card`）、零外链指挥舱（`cockpit_ui`） |
| **2. 执行与记忆层** | `05_engines/`、`06_playbooks/` | SQLite FTS5 轻量索引与 1 跳召回（`knowledge_graph`）、支持真多进程子赛道的 5 路盲赛马（`nightwatch_racer`）；`06_playbooks/` 为模板占位 |
| **3. 护栏与仲裁层** | `03_guards/` | `redline_guard`（双协议 + `shlex/ast` + 密码学验签）、`heal_arbiter`、`undo_journal`、`escalation_triage`、`privacy_lint` |
| **4. 契约与内核层** | `01_contracts/`、`02_kernel/` | 5 份 JSON Schema、`adapters`（`GitVcsUndoAdapter`、`MacOsSandboxExecRunner`、`SrtSandboxRunnerAdapter`；`JjVcsUndoAdapter` 为实验预留槽位）、`brain_db`、`compiler_6op`、`constitution_compiler`、`fast_scan_cache`、`event_kernel` |
| **5. 规则源层** | `00_constitution/` | 软硬件双层规则源 `redlines.json`（防篡改依赖本地 Hook 与密码学验签） |

---

## 七、本地核验与参与共建

```sh
# 1. 运行全量单元测试与红队攻防回归（零 .pyc 污染）
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 2. 首日零隐私门禁扫描
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```

- 欢迎提交 Issue、讨论或 Pull Request，详见 [CONTRIBUTING.md](CONTRIBUTING.md)。
- 本项目基于 [MIT License](LICENSE) 开源。
