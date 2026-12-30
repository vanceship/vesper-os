# 01_contracts｜跨层数据契约

本目录定义 VesperOS 各层交互的标准 JSON Schema（Draft 2020-12），作为单库事件总线层与加速自愈层之间的静态契约事实源：

- `finding.schema.json`：提交给 `03_guards/heal_arbiter.py` 的建设性自愈提案结构（强制绑定复现命令、补丁文件、验证命令、回归命令与超时阈值）。
- `envelope.schema.json`：提交给 `03_guards/undo_journal.py` 中 `MandateEnvelope` 的确定性授权信封（时间窗 + `(action, target, content_sha256)` 三元组字节级锁定）。
- `undo.schema.json`：`UndoJournal` 快照清单 `manifest.json` 的单条记录结构（记录 `clone_mode`、`before_sha256` 与 TTL 过期时间戳）。
- `triage.schema.json`：G7 人类注意力防火墙 `EscalationTriageDecision` 与脱敏审计事件 `AttentionShieldEvent` 契约。
- `constitution.schema.json`：V1.2 单源 JSON 宪法（`ConstitutionSource`）与确定性 SHA-256 清单（`ConstitutionManifest`）契约，用于多端极薄规则壳与多角色身份卡编译及 1 字节漂移校验。
