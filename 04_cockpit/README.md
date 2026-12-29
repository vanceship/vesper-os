# 04_cockpit｜夜航指挥层（路线图占位）

本层对应 VesperOS 五层架构中的**指挥层**，核心交互边界严格收敛于人类只做的三件事：

1. **说目标**：自然语言或语音（规划接入 `mlx-audio`）输入高层意图并签发带有效期的 `MandateEnvelope`；
2. **做审美**：审阅经过 `heal_arbiter` 四关实证通过后的候选交付物；
3. **拍红灯**：对触及 `00_constitution/redlines.json` 红灯 5 线的高风险请求做显式放行或急停（`trigger_kill_all`）。

> 当前状态：Phase 1 仅冻结 `01_contracts/envelope.schema.json` 与 `03_guards/undo_journal.py` 后端授权校验接口，前端/语音指挥舱计划于 Phase 5 落地。
