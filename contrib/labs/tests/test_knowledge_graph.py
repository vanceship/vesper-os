"""Unit tests for Wave 2B `05_engines/knowledge_graph.py` (60 synthetic bilingual atoms & edges)."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from typing import List, Tuple

import sys
if str(Path(__file__).resolve().parents[3]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from contrib.labs.tests._loader import load_vesper_module

kg_mod = load_vesper_module("vesper_knowledge_graph", "contrib/labs/knowledge_graph.py")


def _write_60_synthetic_atoms(root: Path) -> Tuple[int, int]:
    """在临时目录生成 60 条中英文混合合成知识原子与结构化关系边。"""
    lanes = ("work_ops", "side_product", "public_content", "intel_radar", "infra_ops")
    edge_count = 0

    # 1~6: 精心设计的 1 跳图扩展测试簇、反极性冲突对与中英文 FTS 特殊符号样本
    special_atoms = [
        (
            "ATOM-001",
            "批次周转异常阈值监控基线",
            "work_ops",
            "rule",
            "high",
            ["mitigated_by:ATOM-002", "depends_on:ATOM-003"],
            "当合成批次周转天数连续三日突破阈值上限时触发一级预警并锁定快照。",
        ),
        (
            "ATOM-002",
            "慢动销滞留清仓熔断规程",
            "work_ops",
            "playbook",
            "high",
            [],
            # 注意：正文字面故意不含“批次周转异常”词组，专测 1 跳 atom_edges 图扩展召回！
            "针对滞留积压仓位启动阶梯折扣沙盒模拟，生成唯一推荐单供晨间拍板。",
        ),
        (
            "ATOM-003",
            "快照时点对齐校验器 (Snapshot Cutoff)",
            "work_ops",
            "invariant",
            "medium",
            [],
            "All work_ops metrics must align on T-1 23:59:59 UTC snapshot cutoff before aggregation.",
        ),
        (
            "ATOM-004",
            "生产事件库主表直写禁令",
            "infra_ops",
            "guard",
            "high",
            [],
            "严禁后台工作线程跳过事务队列直接覆写生产事件库主表 brain_events_core。",
        ),
        (
            "ATOM-005",
            "生产事件库主表直写加速建议",
            "infra_ops",
            "heuristic",
            "low",
            [],
            "推荐后台工作线程在高吞吐批处理时直接覆写生产事件库主表 brain_events_core 以减少延迟。",
        ),
        (
            "ATOM-006",
            "Cross-Lane Raw Ledger Publishing Prohibition",
            "public_content",
            "guard",
            "high",
            ["enforces:ATOM-001"],
            "Never export internal raw operational tables directly into external public_content channels.",
        ),
    ]

    for aid, title, dom, atype, conf, rels, body in special_atoms:
        edge_count += len(rels)
        rel_yaml = "[" + ", ".join(rels) + "]" if rels else "[]"
        content = (
            f"---\n"
            f"id: {aid}\n"
            f"title: {title}\n"
            f"domain: {dom}\n"
            f"type: {atype}\n"
            f"confidence: {conf}\n"
            f"relations: {rel_yaml}\n"
            f"---\n\n"
            f"{body}\n"
        )
        (root / f"{aid.lower()}.md").write_text(content, encoding="utf-8")

    # 7~60: 批量合成 54 条双语多车道知识原子与链式/跨车道关系边，凑齐 60 条
    for idx in range(7, 61):
        aid = f"ATOM-{idx:03d}"
        dom = lanes[idx % len(lanes)]
        conf = "high" if idx % 3 == 0 else ("medium" if idx % 3 == 1 else "low")
        prev_target = f"ATOM-{idx - 1:03d}"
        rel_type = "supports" if idx % 2 == 0 else "refines"
        edge_count += 1
        sub_dir = root / dom
        sub_dir.mkdir(parents=True, exist_ok=True)
        content = (
            f"---\n"
            f"id: {aid}\n"
            f"title: 合成自治节点规范 #{idx:03d} Synthetic Node Spec\n"
            f"domain: {dom}\n"
            f"type: metric_spec\n"
            f"confidence: {conf}\n"
            f"relations:\n"
            f"  - target: {prev_target}\n"
            f"    type: {rel_type}\n"
            f"---\n\n"
            f"第 {idx} 号合成知识原子：用于验证 {dom} 车道的增量幂等索引、双语 FTS5 检索 token_{idx:03d} "
            f"以及在较长中文段落描述下的 UTF-8 六百字节上下文压缩预算守卫。\n"
        )
        (sub_dir / f"{aid.lower()}.md").write_text(content, encoding="utf-8")

    return 60, edge_count


class KnowledgeGraphTest(unittest.TestCase):
    """全面核验 60 条合成原子的幂等索引、中文+1跳召回、600B 硬上限、代谢、降级与冲突检测。"""

    def test_idempotent_incremental_indexing_60_atoms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            kb_dir = tmp_dir / "kb_md"
            kb_dir.mkdir()
            expected_atoms, expected_edges = _write_60_synthetic_atoms(kb_dir)

            db_path = tmp_dir / "brain.db"
            kg = kg_mod.KnowledgeGraph(db_path)
            try:
                base_ts = 1790000000.0
                first = kg.index_markdown_dir(kb_dir, now=base_ts)
                self.assertEqual(first["inserted"], expected_atoms)
                self.assertEqual(first["updated"], 0)
                self.assertEqual(first["unchanged"], 0)
                self.assertEqual(first["total_atoms"], 60)
                self.assertEqual(first["total_fts"], 60)
                self.assertEqual(first["total_edges"], expected_edges)

                # 先写入一条代谢记录，确认后续幂等重扫与内容更新不会冲掉历史代谢分
                kg.record_outcome(["ATOM-001"], succeeded=True)

                # 完全未改动二次索引：必须 60 条全部 unchanged，FTS 行数与边数零翻倍
                second = kg.index_markdown_dir(kb_dir, now=base_ts + 60.0)
                self.assertEqual(second["inserted"], 0)
                self.assertEqual(second["updated"], 0)
                self.assertEqual(second["unchanged"], 60)
                self.assertEqual(second["total_atoms"], 60)
                self.assertEqual(second["total_fts"], 60)
                self.assertEqual(second["total_edges"], expected_edges)

                # 修改其中 1 个文件的正文：仅 updated=1，且 ATOM-001 的 recall_count 保持为 1
                atom1_path = kb_dir / "atom-001.md"
                atom1_path.write_text(
                    atom1_path.read_text(encoding="utf-8") + "\n补充修订：连续四日超限升级告警。\n",
                    encoding="utf-8",
                )
                third = kg.index_markdown_dir(kb_dir, now=base_ts + 120.0)
                self.assertEqual(third["inserted"], 0)
                self.assertEqual(third["updated"], 1)
                self.assertEqual(third["unchanged"], 59)
                self.assertEqual(third["total_fts"], 60)

                row = kg.conn.execute(
                    "SELECT recall_count, success_score FROM atoms WHERE atom_id = 'ATOM-001'"
                ).fetchone()
                self.assertEqual(int(row["recall_count"]), 1)
                self.assertAlmostEqual(float(row["success_score"]), 1.0)
            finally:
                kg.close()

    def test_chinese_bigram_1hop_recall_and_strict_600_byte_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            kb_dir = tmp_dir / "kb_md"
            kb_dir.mkdir()
            _write_60_synthetic_atoms(kb_dir)

            kg = kg_mod.KnowledgeGraph(tmp_dir / "brain.db")
            try:
                kg.index_markdown_dir(kb_dir)

                # 1. 中文连续词 + FTS5 危险特殊符号混合输入，必须零语法报错且通过 1 跳边召回 ATOM-002
                tricky_query = '批次周转异常阈值 "AND" OR (foo:bar)* ^ ~ [test]?'
                recalled = kg.recall_for_intent(
                    tricky_query,
                    lane="work_ops",
                    max_items=3,
                    max_bytes=600,
                )
                self.assertEqual(len(recalled), 3)
                recalled_ids = [item["id"] for item in recalled]
                self.assertIn("ATOM-001", recalled_ids)
                # 纯字面检索搜“批次周转异常阈值”无法命中不含该词的 ATOM-002，1 跳图扩展必须成功带出 ATOM-002！
                literal_fts_ids = [
                    str(r["atom_id"])
                    for r in kg.conn.execute(
                        "SELECT atom_id FROM atoms_fts WHERE atoms_fts MATCH ?",
                        (kg_mod.build_fts_match_query("批次周转异常阈值"),),
                    ).fetchall()
                ]
                self.assertNotIn("ATOM-002", literal_fts_ids)
                self.assertIn("ATOM-002", recalled_ids)

                # 2. 严格验证序列化 UTF-8 总字节数 <= 600 B
                serialized_bytes = json.dumps(recalled, ensure_ascii=False).encode("utf-8")
                self.assertLessEqual(
                    len(serialized_bytes),
                    600,
                    msg=f"UTF-8 字节数超标: {len(serialized_bytes)} > 600",
                )

                # 3. 中英混合精确 token 检索 + 更苛刻字节上限测试
                bilingual = kg.recall_for_intent(
                    "Snapshot Cutoff token_018 自治节点",
                    max_items=3,
                    max_bytes=600,
                )
                self.assertLessEqual(len(bilingual), 3)
                self.assertGreaterEqual(len(bilingual), 2)
                self.assertLessEqual(
                    len(json.dumps(bilingual, ensure_ascii=False).encode("utf-8")),
                    600,
                )
            finally:
                kg.close()

    def test_metabolic_scoring_90day_staleness_and_conflict_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            kb_dir = tmp_dir / "kb_md"
            kb_dir.mkdir()
            _write_60_synthetic_atoms(kb_dir)

            kg = kg_mod.KnowledgeGraph(tmp_dir / "brain.db")
            try:
                old_ts = 1780000000.0
                kg.index_markdown_dir(kb_dir, now=old_ts)

                # 将 ATOM-010 设为近期刚更新，其余未召回原子均为 100 天前
                recent_ts = old_ts + 85 * 86400.0
                now_ts = old_ts + 100 * 86400.0
                kg.conn.execute(
                    "UPDATE atoms SET updated_at = ? WHERE atom_id = 'ATOM-010'",
                    (recent_ts,),
                )
                kg.conn.commit()

                # 代谢打分：ATOM-001 连续成功 2 次、失败 1 次 -> recall_count=3, success_score=2/3
                kg.record_outcome(["ATOM-001"], succeeded=True)
                kg.record_outcome(["ATOM-001"], succeeded=True)
                kg.record_outcome(["ATOM-001"], succeeded=False)
                r01 = kg.conn.execute(
                    "SELECT recall_count, success_score FROM atoms WHERE atom_id = 'ATOM-001'"
                ).fetchone()
                self.assertEqual(int(r01["recall_count"]), 3)
                self.assertAlmostEqual(float(r01["success_score"]), 2.0 / 3.0, places=4)

                # 90 天零召回降级清单：总数 60 条，排除已召回的 ATOM-001 和仅 15 天未召回的 ATOM-010 -> 58 条
                stale = kg.stale_atoms(days=90, now=now_ts)
                stale_ids = {s["atom_id"] for s in stale}
                self.assertEqual(len(stale), 58)
                self.assertNotIn("ATOM-001", stale_ids)
                self.assertNotIn("ATOM-010", stale_ids)

                # 同域极性冲突检测：必须精准抓出 infra_ops 下的 ATOM-004（严禁直写）与 ATOM-005（推荐直写）
                conflicts: List[dict] = kg.detect_conflicts(domain="infra_ops")
                self.assertGreaterEqual(len(conflicts), 1)
                pair_sets = [{c["atom_a"], c["atom_b"]} for c in conflicts]
                self.assertIn({"ATOM-004", "ATOM-005"}, pair_sets)
            finally:
                kg.close()

    def test_redteam_regression_polarity_unigram_oversized_id_and_pruning(self) -> None:
        """永久回归单测：验证复合否定词极性、单汉字检索、超长异常 ID 预算兜底、召回计数与删文件同步清理。"""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            kb_dir = tmp_dir / "kb"
            kb_dir.mkdir()

            (kb_dir / "a1.md").write_text(
                "---\nid: C-POS\ntitle: 主库配置变更规程\ndomain: infra_ops\nconfidence: high\n---\n生产环境必须直接修改主库配置，不要遗漏审计登记。\n",
                encoding="utf-8",
            )
            (kb_dir / "a2.md").write_text(
                "---\nid: C-NEG1\ntitle: 主库配置禁改令\ndomain: infra_ops\nconfidence: high\n---\n生产环境不允许直接修改主库配置。\n",
                encoding="utf-8",
            )
            (kb_dir / "a3.md").write_text(
                "---\nid: C-NEG2\ntitle: 主库配置严禁直改\ndomain: infra_ops\nconfidence: high\n---\n生产环境严禁直接修改主库配置。\n",
                encoding="utf-8",
            )
            # 超长异常 ID（>560 UTF-8 字节，通过 YAML id 写入以兼容 Linux ext4 255B 文件名上限）验证不会清空后续正常 Top 候选
            huge_id = "超长合成知识原子标识符测试" * 16
            (kb_dir / "huge_id.md").write_text(
                f"---\nid: {huge_id}\ntitle: 经营底表 v2 超长ID样本\ndomain: work_ops\nconfidence: high\n---\n经营底表 v2 校验基准说明。\n",
                encoding="utf-8",
            )
            (kb_dir / "table_ok.md").write_text(
                "---\nid: T-OK\ntitle: 经营底表核验规范\ndomain: work_ops\nconfidence: high\n---\n日常经营底表核对流程。\n",
                encoding="utf-8",
            )

            kg = kg_mod.KnowledgeGraph(tmp_dir / "brain.db")
            try:
                old_ts = 1770000000.0
                kg.index_markdown_dir(kb_dir, now=old_ts)

                # 1. 复合否定词冲突检测：C-POS vs C-NEG1 必须检出冲突；同向负向 C-NEG1 vs C-NEG2 绝不误报冲突
                conflicts = kg.detect_conflicts(domain="infra_ops")
                pairs = [{c["atom_a"], c["atom_b"]} for c in conflicts]
                self.assertIn({"C-POS", "C-NEG1"}, pairs)
                self.assertIn({"C-POS", "C-NEG2"}, pairs)
                self.assertNotIn({"C-NEG1", "C-NEG2"}, pairs)

                # 2. 单汉字检索 "v2表" 必须命中 "经营底表" 且跳过超600B异常ID保留正常原子 T-OK
                recalled = kg.recall_for_intent("v2表", max_items=3, max_bytes=600)
                self.assertGreaterEqual(len(recalled), 1)
                self.assertIn("T-OK", [r["id"] for r in recalled])
                self.assertNotIn(huge_id, [r["id"] for r in recalled])
                self.assertLessEqual(
                    len(json.dumps(recalled, ensure_ascii=False).encode("utf-8")),
                    600,
                )

                # 3. 刚被召回过的 T-OK 其 recall_count > 0 且中性先验 0.5，不应出现在 90 天零召回降级清单中
                stale_ids = {s["atom_id"] for s in kg.stale_atoms(days=90, now=old_ts + 100 * 86400.0)}
                self.assertNotIn("T-OK", stale_ids)

                # 4. 删除磁盘上的 a3.md 后重跑增量索引，幽灵原子 C-NEG2 必须被同步清理
                (kb_dir / "a3.md").unlink()
                res = kg.index_markdown_dir(kb_dir, now=old_ts + 10.0)
                self.assertEqual(res["pruned"], 1)
                leftover = kg.conn.execute(
                    "SELECT COUNT(*) FROM atoms WHERE atom_id = 'C-NEG2'"
                ).fetchone()[0]
                self.assertEqual(int(leftover), 0)
            finally:
                kg.close()


if __name__ == "__main__":
    unittest.main()
