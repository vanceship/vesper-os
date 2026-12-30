# 参与共建指南（CONTRIBUTING）

感谢一起打磨 **VesperOS（夜航）**。本仓库坚持 **Local-First、零外部依赖、首日零隐私、确定性门禁优先**，请提交 Issue 或 Pull Request 前先浏览下面 3 步。

## 一、零依赖环境要求

- **Python 3.10+**（核心内核与护栏 100% 纯标准库，**无需 `pip install`、无需 Docker**）
- **Git**（用于隔离 `git worktree` 自愈仲裁测试）
- 推荐平台：macOS（完整支持 APFS `clonefile` 与离线语音 `say`）或 Linux（自动降级至安全 fail-closed 适配器）

## 二、本地开发与自检（3 条命令）

```sh
# 1. 一键环境健康体检（隐私门禁 + SQLite FTS5 + 红线攻防 + 适配器探测）
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py doctor --json

# 2. 全量单元测试与边界回归
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -v

# 3. 首日零隐私扫描门禁
PYTHONDONTWRITEBYTECODE=1 python3 -B 03_guards/privacy_lint.py --root . --json
```

> 建议始终使用 `PYTHONDONTWRITEBYTECODE=1 python3 -B` 运行，避免在工作区留下 `.pyc` / `__pycache__`。

## 三、PR 合并 4 条硬门禁

1. **核心零依赖**：`00_constitution/` ～ `05_engines/` 与 `vesper.py` 必须保持 100% Python 纯标准库；如需接入重型扩展（如 `jj`、`duckdb`、`sqlite-vec`），请通过 `02_kernel/adapters.py` 抽象契约按需插拔。
2. **全量单测全绿**：新增或修改功能必须附带离线单测，且 `unittest discover -s tests -v` 全部通过。
3. **零隐私零残留**：`03_guards/privacy_lint.py --root . --json` 必须返回 `ok: true`、`violation_count: 0`；严禁提交个人绝对路径、真实账号/邮箱、密钥或运行时状态文件（数据库、撤回日志请通过 `--state-dir` 或 `$VESPER_STATE_DIR` 隔离在仓库外）。
4. **建设性自愈（强烈推荐）**：修复 Bug 或安全边界时，欢迎使用内置四关仲裁器自检，确保补丁真正命中根因且非“假绿”：

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B vesper.py arbitrate \
  --repo . \
  --finding /path/to/finding.json \
  --json
```

四关流程：**隔离 `git worktree` 复现（原版红）→ 合入最小补丁（补丁绿）→ 仓内全量回归（全量绿）→ 反向撤销补丁重跑（复红验真）**。

## 四、提 Issue / PR 建议

- **提 Bug**：附复现步骤、操作系统/Python 版本及期望 vs 实际输出；如已附最小补丁更好。
- **提新特性**：优先说明它减少了哪一类人工打扰、提升了哪项确定性保障，还是加速了哪个核心路径。
- **协议说明**：提交到本仓库的代码默认采用 [MIT License](LICENSE)。
