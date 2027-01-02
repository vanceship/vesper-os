# 无头云沙箱、Shim 拓扑与旧规则迁移指南

> [English](CLOUD_SANDBOX_SHIM_MIGRATION.md) | **简体中文**
>
> 适用于 VesperOS 纯 Rust `v0.0.19`（无头 Linux/POSIX 云沙箱、CI 环境以及从旧版 `v0.0.12` 规则账本迁移）。

---

## 1. 无头云沙箱 / CI 场景部署 13 写命令 Shim 拓扑

在没有宿主 IDE 钩子（无 `~/.claude/settings.json`、`~/.cursor/hooks.json`、无宿主环境变量标记）的**无头容器、CI 运行器或 POSIX 云沙箱**中，使用 `--no-profile` 部署 13 个写命令 Shim：

```sh
vesper activate \
  --shims \
  --policy .vesper/protected_paths.json \
  --preset recommended \
  --bin-dir "$HOME/.local/share/vesper/shims" \
  --rule-ledger .vesper/rule_ledger.json \
  --no-profile

# 将 Shim 目录置于沙箱 PATH 最前
export PATH="$HOME/.local/share/vesper/shims:$PATH"
```

- **覆盖的 13 个写命令**：`rm`、`mv`、`cp`、`dd`、`truncate`、`sed`、`tee`、`ln`、`install`、`rsync`、`patch`、`tar`、`unzip`。
- **防无限递归**：Shim 在执行前完成 `G1`--`G8` 策略校验，再跳过 `--bin-dir` 解析系统真实二进制，避免 `PATH` 前置引发递归调用。
- **保护与放行**：命中 `protected_paths.json` 或 `rule_ledger.json`（`forbid_path`）的删除/写入返回非零退出码并保留原文件；未受保护的临时目录操作正常放行。
- **`--no-profile`**：不改写 `~/.bashrc` 或 `~/.zshrc`，适合确定性容器镜像与 CI 流水线。

---

## 2. 安全拦截与输出折叠彻底解耦

| 子系统 | 触发条件 | 无标记 `env -i` 沙箱行为 |
| :--- | :--- | :--- |
| **安全护栏（`G1`--`G8`）** | `vesper exec`、`vesper hook` 与 Shim 默认常开 | 即使剥离 `CLAUDECODE`、`CODEX_SANDBOX`、`CURSOR_TRACE_ID`、`ANTIGRAVITY_*`、`ORCA_*` 等全部宿主标记仍**强制拦截** |
| **无损输出折叠** | 仅在 `VESPER_AGENT_MODE=1`（或宿主标记/显式折叠参数）时开启 | 未请求折叠时保持原始输出，严守 TTY、二进制 NUL 与机器可读标记透传锁 |

无需为了启用安全护栏而强行设置 `VESPER_AGENT_MODE=1`。

---

## 3. 旧版 `v0.0.12` Python `re` 环视迁移与纯 Rust 规则生命周期

纯 Rust `regex` 引擎坚持线性时间匹配，并支持对旧版 Python `re` 单层环视（如 `(?!...)` / `(?=...)`）做确定性线性降维与自动迁移：

```sh
# 体检旧规则账本中的环视与非法正则（只读不改盘）
vesper rules verify --ledger .vesper/rule_ledger.json --json

# 自动将可迁移负向环视改写为线性 patterns + except_patterns
vesper rules verify --ledger .vesper/rule_ledger.json --fix --json

# 复检确认退出码为 0
vesper rules verify --ledger .vesper/rule_ledger.json --json
```

- **改写示例**：`^rm\s+-rf\s+(?!/tmp/safe_scratch)` -> `patterns: ["^rm\\s+-rf\\s+"]` + `except_patterns: ["^rm\\s+-rf\\s+/tmp/safe_scratch"]`。
- **分域 fail-closed**：遇到真正无法编译的畸形正则（如 `^rm\s+([unclosed`）时，**命令域严格拒绝**（`[G8:RULE_COMPILE_ERROR]` 并附带 `vesper rules verify --fix` / `vesper rules demote --rule-id <ID>` 修复提示），绝不静默放行；同时非命令路径读写与 `verify` / `demote` 恢复命令保持可用，避免整仓锁死。

### 纯 Rust 完整规则生命周期

```sh
# 1. 从 Markdown 编译可机械化禁止条款为候选 PolicyIR
vesper rules compile --workspace . --file AGENTS.md --ledger .vesper/rule_ledger.json --json

# 2. 将候选规则写入工作区账本（staged）
vesper rules apply --workspace . --ledger .vesper/rule_ledger.json --json

# 3. 运行变异自证门禁并签发只读 0400 审批令牌
vesper rules gate --workspace . --ledger .vesper/rule_ledger.json --rule-id <ID> --json

# 4. 校验收据与 0400 令牌后晋升为 verified 正式强制执行
vesper rules promote --workspace . --ledger .vesper/rule_ledger.json --rule-id <ID> --json

# 5. 随时安全撤销/隔离指定规则
vesper rules demote --workspace . --ledger .vesper/rule_ledger.json --rule-id <ID> --json
```

---

## 4. 防线体检与只读加固（`vesper audit`、`vesper harden`）

```sh
# 校验 Shim、策略清单与账本完整性（退出码 0 = HEALTHY，非零 = DRIFTED）
vesper audit --json

# 将清单、账本与 Shim 锁定为只读（0444/0555）或内核不可变
vesper harden --level immutable --json
```

- **篡改告警**：Shim 或策略清单被改动哪怕 1 字节，`vesper audit` 返回非零（`DRIFTED`），且 `vesper doctor --json` 同步报出防线漂移。
- **容器/非 root 诚实降级**：在无法设置内核不可变标志（如非特权容器/非 root Linux）的环境中，`vesper harden --level immutable` 回落至 POSIX `0444`/`0555` 只读加固（L1），在 JSON 中如实汇报当前级别并返回退出码 `0`。
