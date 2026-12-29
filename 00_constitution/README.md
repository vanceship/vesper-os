# 00_constitution｜物理安全宪法核

本目录存放 VesperOS 的最高优先级不可变红灯边界（`redlines.json`）。

## 设计铁律
1. **不可通过配置降级**：`03_guards/undo_journal.py` 中的 `MandateEnvelope` 在代码层硬编码了红灯 5 线黑名单动作与受保护路径守卫；任何企图通过运行时配置清空或覆盖红灯黑名单的信封一律被直接拒绝。
2. **自指保护**：任何指向 `00_constitution/*` 与 `03_guards/*` 的自动写操作均触发 `ERR_REDLINE_PROTECTED_TARGET`，只能由人工显式拍板维护。
3. **纯抽象脱敏**：宪法文件仅定义通用安全分类与动作契约，严禁写入任何具体个人、组织或业务私密信息。
