# 02_kernel｜可插拔内核适配层

本层负责屏蔽底层版本控制引擎（VCS）与进程级操作系统沙盒的实现差异，向上层 `03_guards/` 提供稳定的纯标准库抽象接口。

## 核心适配器（`adapters.py`）

1. **`VcsUndoAdapter`**：
   - 默认实现：`GitVcsUndoAdapter`（基于一次性 `git worktree add/remove --force`、`git apply` / `git apply -R` 与分支强制回收，确保裁决过程零残留）。
   - 演进槽位：`JjVcsUndoAdapter`（预留 Phase 3 无缝切换 `jj-vcs/jj` 并发工作区与 `jj op undo`）。
2. **`SandboxRunnerAdapter`**：
   - 默认实现：`MacOsSandboxExecRunner`（支持进程组级超时强杀 `os.killpg`、强制禁写 `.pyc` 以及可选的 macOS `/usr/bin/sandbox-exec` 全断网策略包裹）。
   - 演进槽位：`SrtSandboxRunnerAdapter`（预留 Phase 3 无缝切换 `anthropics/sandbox-runtime`）。

## V1.0–V1.2 纯标准库内核引擎

- `brain_db.py`：SQLite WAL 单库事件总线、合同账本、双时态事实与注意力账本。
- `compiler_6op.py`：6 算子确定性数据编译流水线。
- `constitution_compiler.py`（V1.2）：单源 JSON 宪法编译引擎（极薄规则壳、身份卡、硬字节上限、确定性 `manifest.json` 与 1 字节漂移检测）。
- `fast_scan_cache.py`（V1.2）：SQLite WAL 内容寻址增量扫描缓存引擎（5 键防假绿校验与 1,000 文件交错压测）。
- `event_kernel.py`（V1.2）：零 LLM 空转统一事件调度内核（只读传感器回调/钩子、冷却、去重、聚合与 `<=500 B` UTF-8 唤醒负载，持久化复用到 `brain.db`）。
