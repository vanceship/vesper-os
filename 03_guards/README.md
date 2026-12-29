# 03_guards｜加速自愈与确定性门禁层（Phase 1 核心）

本目录包含 VesperOS Phase 1 落地的三大纯标准库硬核安全与自愈模块：

1. **`privacy_lint.py`｜首日零隐私扫描门禁**
   - 拦截个人真实绝对路径模式（macOS `/Users/<name>/`、外置卷 `/Volumes/<volume>/`、Linux `/home/<name>/`、Windows `C:\Users\<name>\`）、常见 API Key/Token/私钥头正则，并支持外部明文词表（`--blocklist-file`）与零明文入仓的 SHA-256 哈希词表（`--blocklist-sha256`）。
2. **`heal_arbiter.py`｜建设性自愈四关仲裁器**
   - 践行「不带补丁的问题不算问题」：在一次性隔离 `git worktree` 中依次执行 **关 1 原版必红 → 关 2 补丁必绿 → 关 3 全量回归绿 → 关 4 反向撤回必复警**，彻底杜绝无复现嘴炮与假绿作弊补丁。
3. **`undo_journal.py`｜瞬时撤回日志与确定性授权信封**
   - `UndoJournal`：优先使用 macOS APFS `cp -c`（`clonefile`）实现 10 分钟 TTL 零拷贝快照与 SHA-256 原子恢复；`expire()` 硬断言绝不触碰原业务路径。
   - `MandateEnvelope`：硬编码不可移除的红灯 5 线黑名单与受保护目标守卫，支持 `kill_all` 急停与 `(action, target, sha256(content_bytes))` 字节级精确核验。
