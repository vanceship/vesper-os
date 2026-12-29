# 02_kernel｜可插拔内核适配层

本层负责屏蔽底层版本控制引擎（VCS）与进程级操作系统沙盒的实现差异，向上层 `03_guards/` 提供稳定的纯标准库抽象接口。

## 核心适配器（`adapters.py`）

1. **`VcsUndoAdapter`**：
   - 默认实现：`GitVcsUndoAdapter`（基于一次性 `git worktree add/remove --force`、`git apply` / `git apply -R` 与分支强制回收，确保裁决过程零残留）。
   - 演进槽位：`JjVcsUndoAdapter`（预留 Phase 3 无缝切换 `jj-vcs/jj` 并发工作区与 `jj op undo`）。
2. **`SandboxRunnerAdapter`**：
   - 默认实现：`MacOsSandboxExecRunner`（支持进程组级超时强杀 `os.killpg`、强制禁写 `.pyc` 以及可选的 macOS `/usr/bin/sandbox-exec` 全断网策略包裹）。
   - 演进槽位：`SrtSandboxRunnerAdapter`（预留 Phase 3 无缝切换 `anthropics/sandbox-runtime`）。
