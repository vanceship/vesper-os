# 04_cockpit｜交互与决策卡层（Cockpit）

本层面向人类极简审批界面，目前以 100% Python 标准库落地 3 个核心模块：

1. **`intent_compiler.py`**：确定性中文规则路由原型，将自然语言口令拆解为车道（lane）、风险灯色（green/yellow/red）与不变量清单；跨车道敏感外流默认升级为红灯。
2. **`decision_card.py`**：严格 7 行唯一推荐决策卡校验与渲染器（拒绝多选一与半成品占位词），并在 macOS 上支持调用 `/usr/bin/say` 离线合成 `.aiff` 音频简报。
3. **`cockpit_ui.py`**：零外链、无外部 CDN 的离线单页 HTML 指挥舱渲染器（内置零外链硬校验，展示唯一推荐成品、撤回快照状态与授权信封）。

## 诚实边界
- `intent_compiler.py` 当前为**确定性中文关键词与句式规则路由原型**，未接入 LLM 语义理解或跨语种自然语言解析；
- 语音播报依赖 macOS 本地 `/usr/bin/say`（非 macOS 宿主仅支持 `--dry-run` 文本脚本输出，未集成 `mlx-audio`）。
