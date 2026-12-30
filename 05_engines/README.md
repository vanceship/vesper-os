# 05_engines｜执行与记忆引擎层（Engines）

本层以 100% Python 标准库落地 2 个引擎模块：

1. **`knowledge_graph.py`**：基于 SQLite FTS5 的轻量本地 Markdown 知识原子索引与 1 跳图谱召回引擎，支持增量扫描与严格 UTF-8 字节预算（默认 `<= 600 B`）裁剪，并基于任务结果回写命中权重。
2. **`nightwatch_racer.py`**：5 路盲赛马（4 路候选 + 1 路必选对抗毒丸金丝雀）与唯一推荐裁决引擎。
   - 支持子进程 `command` 赛道，在 `parallel=True` 下通过 `concurrent.futures.ProcessPoolExecutor` 真多进程并行隔离执行（每路独占独立临时目录与超时控制）；
   - 传入不可 pickle 的闭包/`lambda` 时平滑降级为串行执行并在 `summary_json` 如实标注 `execution_mode: "inprocess_fallback"`；
   - 内置周额度 10% 熔断与连续 7 日采纳率 `< 40%` 自动降频。

## 诚实边界
- `knowledge_graph.py` 为**SQLite FTS5 轻量本地关键词/二字切片索引与 1 跳关系召回**，非向量数据库或大规模图数据库；
- 持久化多车道工作流引擎（如 `dbos-transact-py`、`jj-vcs/jj`）尚未接入生产路径。
