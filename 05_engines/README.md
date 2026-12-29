# 05_engines｜隔离车道执行引擎层（路线图占位）

本层对应 VesperOS 五层架构中的**隔离车道层**运行时底座，负责调度多智能体在各自隔离的工作区车道中并发规划、编码、查错与提交自愈补丁。

## 跨层对接契约
- 车道内产生的所有修复提案必须封装为 `01_contracts/finding.schema.json` 提交至 `03_guards/heal_arbiter.py` 裁决；
- 车道内对受管工作区的一切文件落盘必须先通过 `MandateEnvelope.authorize()` 校验并登记 `UndoJournal.snapshot()`。

> 当前状态：Phase 1 已完成底层隔离 worktree 适配器（`02_kernel/adapters.py`）与门禁闭环，持久化多车道调度引擎（拟复用 `dbos-transact-py`、`jj-vcs/jj`、`pydantic-ai`）计划于 Phase 2–5 渐进落地。
