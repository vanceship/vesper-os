"""VesperOS 活体认知图谱引擎 (`05_engines/knowledge_graph.py`)。

核心能力：
1. 严格遵循 `BRAIN_DB_SCHEMA_CONTRACT.md` 幂等初始化 SQLite WAL Schema（`atoms`、`atoms_fts`、`atom_edges` 等表）；
2. 中文二字切片（bigram）+ 单字辅助 FTS5 索引与特殊符号零报错转义查询，保障中英文混合与单字检索稳健；
3. Markdown 目录只读增量幂等索引（解析简化 YAML frontmatter 与关系边，同步清理已移除文件，重复索引不翻倍）；
4. FTS5 + 1 跳 `atom_edges` 图扩展 + 置信度与 `success_score` 重排，严格返回 Top 3 且 UTF-8 序列化总字节数 `<= 600 B`；
5. 代谢打分（`record_outcome`）、90 天零召回降级清单（`stale_atoms`）与同域反极性冲突检测（`detect_conflicts`）。
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import sqlite3
import time
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    tenant TEXT NOT NULL,
    lane TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    input_rev INTEGER NOT NULL,
    lease_epoch INTEGER NOT NULL DEFAULT 1,
    dedup_key TEXT UNIQUE NOT NULL,
    causation_json TEXT NOT NULL,
    payload_ref TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS contracts (
    contract_id TEXT PRIMARY KEY,
    lane TEXT NOT NULL,
    desired_state TEXT NOT NULL,
    risk_light TEXT NOT NULL,
    status TEXT NOT NULL,
    invariants_json TEXT NOT NULL,
    oracle_json TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS facts (
    fact_id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    metric_key TEXT NOT NULL,
    value_num REAL,
    value_text TEXT,
    unit TEXT NOT NULL,
    effective_time TEXT NOT NULL,
    observed_time TEXT NOT NULL,
    source_rev TEXT NOT NULL,
    is_retracted INTEGER NOT NULL DEFAULT 0,
    replaces_fact_id TEXT
);

CREATE TABLE IF NOT EXISTS atoms (
    atom_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    domain TEXT NOT NULL,
    atom_type TEXT NOT NULL,
    confidence TEXT NOT NULL,
    body TEXT NOT NULL,
    source_path TEXT NOT NULL,
    recall_count INTEGER NOT NULL DEFAULT 0,
    success_score REAL NOT NULL DEFAULT 0.0,
    updated_at REAL NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS atoms_fts USING fts5(
    atom_id UNINDEXED,
    title,
    domain,
    body
);

CREATE TABLE IF NOT EXISTS atom_edges (
    src_id TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    rel_type TEXT NOT NULL,
    PRIMARY KEY (src_id, dst_id, rel_type)
);

CREATE TABLE IF NOT EXISTS races (
    race_id TEXT PRIMARY KEY,
    contract_id TEXT NOT NULL,
    lane TEXT NOT NULL,
    winner_branch TEXT NOT NULL,
    winner_score REAL NOT NULL,
    total_branches INTEGER NOT NULL,
    quota_cost_pct REAL NOT NULL,
    oracle_passed INTEGER NOT NULL,
    hit_adopted INTEGER,
    summary_json TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS attention_ledger (
    entry_id TEXT PRIMARY KEY,
    day_str TEXT NOT NULL,
    category TEXT NOT NULL,
    human_seconds REAL NOT NULL,
    interruptions INTEGER NOT NULL,
    auto_handled INTEGER NOT NULL,
    note TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""

_CJK_SEQ_RE = re.compile(r"[\u4e00-\u9fff]+")
_ASCII_WORD_RE = re.compile(r"[A-Za-z0-9_]+")

# 常见正向规则末尾附带的防遗漏从句（提取极性前先剥离，避免把“必须开启X，不要遗漏”误判为负向禁令）
_BENIGN_REMINDER_RE = re.compile(
    r"(?:不要|切勿|不可|不得|严禁)(?:遗漏|忘记|漏掉|忽视|忽略)"
)

# 复合否定词（必须在正向词检测前优先匹配并剔除，防止“不允许/不推荐”因含子串“允许/推荐”反判为正向）
_NEGATIVE_COMPOUND_TERMS: Tuple[str, ...] = (
    "不允许",
    "不推荐",
    "不应当",
    "不应该",
    "不建议",
    "不放行",
    "不可直接",
    "不能直接",
    "不得直接",
    "do not allow",
    "don't allow",
    "not allowed",
    "not recommended",
    "never allow",
)

_NEGATIVE_POLARITY_TERMS: Tuple[str, ...] = _NEGATIVE_COMPOUND_TERMS + (
    "严禁",
    "禁止",
    "不要",
    "不得",
    "切勿",
    "不可",
    "禁用",
    "拒绝",
    "不准",
    "must not",
    "forbid",
    "forbidden",
    "prohibit",
    "never",
    "disallow",
)

_POSITIVE_POLARITY_TERMS: Tuple[str, ...] = (
    "必须",
    "推荐",
    "直接",
    "应当",
    "优先",
    "强制",
    "允许",
    "默认开启",
    "立即启用",
    "放行",
    "must",
    "recommend",
    "recommended",
    "always",
    "directly",
    "allow",
)

_STOP_BIGRAMS: frozenset[str] = frozenset(
    {
        "严禁",
        "禁止",
        "不要",
        "不得",
        "切勿",
        "不可",
        "禁用",
        "拒绝",
        "不允",
        "不推",
        "不应",
        "必须",
        "推荐",
        "直接",
        "应当",
        "优先",
        "强制",
        "允许",
        "可以",
        "进行",
        "操作",
        "系统",
        "使用",
        "时候",
        "所有",
        "任何",
        "或者",
        "以及",
        "通过",
    }
)

_STOP_ASCII: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "when",
        "all",
        "any",
        "use",
        "using",
        "must",
        "not",
        "never",
        "forbid",
        "forbidden",
        "prohibit",
        "recommend",
        "recommended",
        "always",
        "directly",
        "allow",
        "allowed",
        "should",
        "can",
        "into",
        "from",
    }
)

_CONFIDENCE_WEIGHTS: Dict[str, float] = {
    "high": 1.0,
    "verified": 1.0,
    "高": 1.0,
    "medium": 0.65,
    "med": 0.65,
    "中": 0.65,
    "low": 0.30,
    "draft": 0.25,
    "低": 0.30,
}


def apply_pragmas(conn: sqlite3.Connection) -> None:
    """按冻结契约统一配置 SQLite 连接 PRAGMA。"""
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")


def ensure_schema(conn: sqlite3.Connection) -> None:
    """幂等初始化 `brain.db` 冻结 Schema 契约中的全部表。"""
    apply_pragmas(conn)
    conn.executescript(SCHEMA_SQL)
    conn.commit()


def extract_cjk_ngrams(text: str, *, include_unigrams: bool = False) -> List[str]:
    """将连续汉字序列切分为二字切片（bigram）；`include_unigrams=True` 时补充单字辅助索引以支撑单汉字查询。"""
    tokens: List[str] = []
    unigrams_seen: Set[str] = set()
    for match in _CJK_SEQ_RE.finditer(text):
        run = match.group(0)
        if len(run) == 1:
            tokens.append(run)
        else:
            for i in range(len(run) - 1):
                tokens.append(run[i : i + 2])
            if include_unigrams:
                for ch in run:
                    if ch not in unigrams_seen:
                        unigrams_seen.add(ch)
                        tokens.append(ch)
    return tokens


def build_fts_indexed_text(text: str) -> str:
    """生成写入 `atoms_fts` 的增强文本（原文 + 中文二字切片 + 去重单字辅助词）。"""
    if not text:
        return ""
    ngrams = extract_cjk_ngrams(text, include_unigrams=True)
    if not ngrams:
        return text
    return f"{text} {' '.join(ngrams)}"


def build_fts_match_query(query: str) -> str:
    """构造安全转义的 FTS5 `MATCH` 布尔表达式，免疫所有特殊符号注入。"""
    if not query or not query.strip():
        return ""

    seen: Set[str] = set()
    safe_terms: List[str] = []

    for m in _ASCII_WORD_RE.finditer(query):
        w = m.group(0).lower()
        if w not in seen:
            seen.add(w)
            safe_terms.append(w)

    # 查询侧对 >=2 汉字串切二字 bigram 保精度，对单汉字块保留单字命中索引中的 unigram
    for ng in extract_cjk_ngrams(query, include_unigrams=False):
        if ng not in seen:
            seen.add(ng)
            safe_terms.append(ng)

    if not safe_terms:
        return ""
    return " OR ".join(f'"{term}"' for term in safe_terms)


def _strip_yaml_quotes(raw: str) -> str:
    val = raw.strip()
    if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        return val[1:-1].strip()
    return val


def _parse_relation_token(token: str) -> Optional[Tuple[str, str]]:
    """解析单条关系字符串（如 `supports:ATOM-02` 或 `ATOM-02`），返回 `(rel_type, dst_id)`。"""
    cleaned = _strip_yaml_quotes(token)
    if not cleaned:
        return None
    if ":" in cleaned:
        rel, dst = cleaned.split(":", 1)
        rel_s = _strip_yaml_quotes(rel) or "related_to"
        dst_s = _strip_yaml_quotes(dst)
        if dst_s:
            return (rel_s, dst_s)
        return None
    return ("related_to", cleaned)


def parse_markdown_atom(md_text: str, fallback_id: str) -> Dict[str, object]:
    """解析带简化 YAML frontmatter 的 Markdown 知识原子文件。"""
    lines = md_text.splitlines()
    meta: Dict[str, str] = {}
    relations: List[Tuple[str, str]] = []
    body_start = 0

    if lines and lines[0].strip() == "---":
        end_idx = -1
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                end_idx = idx
                break

        if end_idx != -1:
            body_start = end_idx + 1
            in_relations_block = False
            pending_rel_dict: Dict[str, str] = {}

            def _flush_pending_rel() -> None:
                dst = pending_rel_dict.get("target") or pending_rel_dict.get("dst") or pending_rel_dict.get("id")
                if dst:
                    rtype = pending_rel_dict.get("type") or pending_rel_dict.get("rel") or "related_to"
                    relations.append((rtype, dst))
                pending_rel_dict.clear()

            for fm_line in lines[1:end_idx]:
                stripped = fm_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue

                is_indented_or_list = fm_line.startswith((" ", "\t")) or stripped.startswith("-")
                if in_relations_block and is_indented_or_list:
                    if stripped.startswith("-"):
                        _flush_pending_rel()
                        item_body = stripped[1:].strip()
                        if not item_body:
                            continue
                        if ":" in item_body:
                            k_part, v_part = item_body.split(":", 1)
                            k_clean = k_part.strip().lower()
                            v_clean = _strip_yaml_quotes(v_part)
                            if k_clean in {"target", "dst", "id", "type", "rel"}:
                                pending_rel_dict[k_clean] = v_clean
                                continue
                        parsed_rel = _parse_relation_token(item_body)
                        if parsed_rel:
                            relations.append(parsed_rel)
                    elif ":" in stripped:
                        rk, rv = stripped.split(":", 1)
                        pending_rel_dict[rk.strip().lower()] = _strip_yaml_quotes(rv)
                    continue

                _flush_pending_rel()
                in_relations_block = False

                if ":" not in stripped:
                    continue
                key, val = stripped.split(":", 1)
                key_norm = key.strip().lower()
                val_clean = val.strip()

                if key_norm == "relations":
                    if not val_clean:
                        in_relations_block = True
                    elif val_clean.startswith("[") and val_clean.endswith("]"):
                        inner = val_clean[1:-1].strip()
                        if inner:
                            for raw_tok in inner.split(","):
                                parsed_rel = _parse_relation_token(raw_tok)
                                if parsed_rel:
                                    relations.append(parsed_rel)
                    else:
                        parsed_rel = _parse_relation_token(val_clean)
                        if parsed_rel:
                            relations.append(parsed_rel)
                else:
                    meta[key_norm] = _strip_yaml_quotes(val_clean)

            _flush_pending_rel()

    body = "\n".join(lines[body_start:]).strip()
    atom_id = meta.get("id") or fallback_id
    title = meta.get("title") or atom_id
    domain = meta.get("domain") or "general"
    atom_type = meta.get("type") or meta.get("atom_type") or "rule"
    confidence = meta.get("confidence") or "medium"

    dedup_rels: List[Tuple[str, str]] = []
    seen_rels: Set[Tuple[str, str]] = set()
    for rtype, dst in relations:
        if dst != atom_id and (rtype, dst) not in seen_rels:
            seen_rels.add((rtype, dst))
            dedup_rels.append((rtype, dst))

    return {
        "atom_id": atom_id,
        "title": title,
        "domain": domain,
        "atom_type": atom_type,
        "confidence": confidence,
        "body": body,
        "relations": dedup_rels,
    }


def _confidence_to_float(conf: str) -> float:
    norm = conf.strip().lower()
    if norm in _CONFIDENCE_WEIGHTS:
        return _CONFIDENCE_WEIGHTS[norm]
    try:
        val = float(norm)
        return max(0.0, min(1.0, val))
    except ValueError:
        return 0.5


def _truncate_chars(text: str, max_chars: int) -> str:
    clean = re.sub(r"\s+", " ", text).strip()
    if max_chars <= 0:
        return ""
    if len(clean) <= max_chars:
        return clean
    if max_chars <= 1:
        return clean[:max_chars]
    return clean[: max_chars - 1] + "…"


def _utf8_json_len(payload: object) -> int:
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


def _pack_within_utf8_budget(
    ranked_rows: Sequence[Dict[str, object]],
    max_items: int,
    max_bytes: int,
) -> List[Dict[str, object]]:
    """在严格不超过 `max_bytes` UTF-8 序列化总字节数的约束下贪心打包最多 Top K 原子。"""
    if max_items <= 0 or max_bytes < 2 or not ranked_rows:
        return []

    # 先过滤掉单条最小骨架（无摘要、短标题）依然塞不进预算的极端巨型异常 ID，保留后续正常候选
    viable: List[Dict[str, object]] = []
    for row in ranked_rows:
        minimal_probe = [
            {
                "id": str(row["atom_id"]),
                "title": _truncate_chars(str(row["title"]), 4),
                "domain": _truncate_chars(str(row["domain"]), 16),
                "score": round(float(row["final_score"]), 3),  # type: ignore[arg-type]
                "snippet": "",
            }
        ]
        if _utf8_json_len(minimal_probe) <= max_bytes:
            viable.append(row)
        if len(viable) >= max_items:
            break

    if not viable:
        return []

    def _build_items(rows: Sequence[Dict[str, object]], s_cap: int, t_cap: int, d_cap: int) -> List[Dict[str, object]]:
        out: List[Dict[str, object]] = []
        for r in rows:
            out.append(
                {
                    "id": str(r["atom_id"]),
                    "title": _truncate_chars(str(r["title"]), t_cap),
                    "domain": _truncate_chars(str(r["domain"]), d_cap),
                    "score": round(float(r["final_score"]), 3),  # type: ignore[arg-type]
                    "snippet": _truncate_chars(str(r["body"]), s_cap),
                }
            )
        return out

    # 优先装满最多条数（Top 3），再从丰满摘要逐步收缩到紧凑摘要
    chosen: List[Dict[str, object]] = []
    for row in viable:
        trial_rows = chosen + [row]
        if _utf8_json_len(_build_items(trial_rows, 0, 4, 16)) <= max_bytes:
            chosen = trial_rows

    if not chosen:
        return []

    for s_cap in (32, 24, 18, 12, 6, 0):
        cand = _build_items(chosen, s_cap, 28, 24)
        if _utf8_json_len(cand) <= max_bytes:
            return cand
    for t_cap in (18, 10, 4):
        cand = _build_items(chosen, 0, t_cap, 16)
        if _utf8_json_len(cand) <= max_bytes:
            return cand

    return []


def _extract_topic_terms(text: str) -> Set[str]:
    """提取用于同域冲突比对的主题词集合（剔除极性词与通用虚词）。"""
    cleaned = _BENIGN_REMINDER_RE.sub(" ", text.lower())
    for neg in _NEGATIVE_POLARITY_TERMS:
        cleaned = cleaned.replace(neg, " ")
    for pos in _POSITIVE_POLARITY_TERMS:
        cleaned = cleaned.replace(pos, " ")

    terms: Set[str] = set()
    for m in _ASCII_WORD_RE.finditer(cleaned):
        w = m.group(0)
        if len(w) >= 2 and w not in _STOP_ASCII:
            terms.add(w)
    for bg in extract_cjk_ngrams(cleaned, include_unigrams=False):
        if len(bg) == 2 and bg not in _STOP_BIGRAMS:
            terms.add(bg)
    return terms


def _detect_polarity(text: str) -> str:
    """识别规则结论极性：先剥离良性防遗漏提醒，再优先匹配复合否定词与禁令词。"""
    cleaned = _BENIGN_REMINDER_RE.sub(" ", text.lower())
    if any(term in cleaned for term in _NEGATIVE_POLARITY_TERMS):
        return "negative"
    if any(term in cleaned for term in _POSITIVE_POLARITY_TERMS):
        return "positive"
    return "neutral"


class KnowledgeGraph:
    """基于 SQLite FTS5 + 关系边表的本地活体认知图谱。"""

    def __init__(self, db_target: Union[str, Path, sqlite3.Connection]) -> None:
        if isinstance(db_target, sqlite3.Connection):
            self._conn = db_target
            self._owns_conn = False
        else:
            self._conn = sqlite3.connect(str(db_target))
            self._owns_conn = True
        self._conn.row_factory = sqlite3.Row
        ensure_schema(self._conn)

    @property
    def conn(self) -> sqlite3.Connection:
        return self._conn

    def close(self) -> None:
        if self._owns_conn:
            self._conn.close()

    def _delete_atom_internal(self, atom_id: str) -> None:
        self._conn.execute("DELETE FROM atoms WHERE atom_id = ?", (atom_id,))
        self._conn.execute("DELETE FROM atoms_fts WHERE atom_id = ?", (atom_id,))
        self._conn.execute("DELETE FROM atom_edges WHERE src_id = ? OR dst_id = ?", (atom_id, atom_id))

    def upsert_atom(
        self,
        *,
        atom_id: str,
        title: str,
        domain: str,
        atom_type: str,
        confidence: str,
        body: str,
        source_path: str,
        relations: Sequence[Tuple[str, str]] = (),
        updated_at: Optional[float] = None,
        _auto_commit: bool = True,
    ) -> str:
        """幂等插入或按内容增量更新单条知识原子；返回 `'inserted' | 'updated' | 'unchanged'`。"""
        ts = float(updated_at if updated_at is not None else time.time())
        existing = self._conn.execute(
            "SELECT title, domain, atom_type, confidence, body, source_path FROM atoms WHERE atom_id = ?",
            (atom_id,),
        ).fetchone()

        existing_edges = {
            (row["rel_type"], row["dst_id"])
            for row in self._conn.execute(
                "SELECT rel_type, dst_id FROM atom_edges WHERE src_id = ?",
                (atom_id,),
            ).fetchall()
        }
        desired_edges = {(rtype, dst) for rtype, dst in relations if dst and dst != atom_id}

        if existing is not None:
            same_fields = (
                existing["title"] == title
                and existing["domain"] == domain
                and existing["atom_type"] == atom_type
                and existing["confidence"] == confidence
                and existing["body"] == body
                and existing["source_path"] == source_path
            )
            if same_fields and existing_edges == desired_edges:
                return "unchanged"

            self._conn.execute(
                """
                UPDATE atoms
                SET title = ?, domain = ?, atom_type = ?, confidence = ?,
                    body = ?, source_path = ?, updated_at = ?
                WHERE atom_id = ?
                """,
                (title, domain, atom_type, confidence, body, source_path, ts, atom_id),
            )
            self._conn.execute("DELETE FROM atoms_fts WHERE atom_id = ?", (atom_id,))
            status = "updated"
        else:
            self._conn.execute(
                """
                INSERT INTO atoms (
                    atom_id, title, domain, atom_type, confidence,
                    body, source_path, recall_count, success_score, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0.0, ?)
                """,
                (atom_id, title, domain, atom_type, confidence, body, source_path, ts),
            )
            status = "inserted"

        self._conn.execute(
            "INSERT INTO atoms_fts (atom_id, title, domain, body) VALUES (?, ?, ?, ?)",
            (
                atom_id,
                build_fts_indexed_text(title),
                domain,
                build_fts_indexed_text(body),
            ),
        )

        self._conn.execute("DELETE FROM atom_edges WHERE src_id = ?", (atom_id,))
        for rtype, dst in sorted(desired_edges):
            self._conn.execute(
                "INSERT OR IGNORE INTO atom_edges (src_id, dst_id, rel_type) VALUES (?, ?, ?)",
                (atom_id, dst, rtype),
            )

        if _auto_commit:
            self._conn.commit()
        return status

    def index_markdown_dir(
        self,
        root_dir: Union[str, Path],
        *,
        now: Optional[float] = None,
        prune_deleted: bool = True,
    ) -> Dict[str, int]:
        """只读增量解析目录下所有 `.md` 文件并幂等同步至 `atoms` / `atoms_fts` / `atom_edges`。"""
        root = Path(root_dir).resolve()
        if not root.is_dir():
            raise FileNotFoundError(f"Markdown 知识目录不存在: {root}")

        inserted = 0
        updated = 0
        unchanged = 0
        pruned = 0
        seen_ids: Set[str] = set()

        md_files = sorted(p for p in root.rglob("*.md") if p.is_file())
        for md_path in md_files:
            rel_source = md_path.relative_to(root).as_posix()
            file_ts = float(now if now is not None else md_path.stat().st_mtime)
            raw_text = md_path.read_text(encoding="utf-8")
            parsed = parse_markdown_atom(raw_text, fallback_id=md_path.stem)
            aid = str(parsed["atom_id"])
            seen_ids.add(aid)
            outcome = self.upsert_atom(
                atom_id=aid,
                title=str(parsed["title"]),
                domain=str(parsed["domain"]),
                atom_type=str(parsed["atom_type"]),
                confidence=str(parsed["confidence"]),
                body=str(parsed["body"]),
                source_path=rel_source,
                relations=parsed["relations"],  # type: ignore[arg-type]
                updated_at=file_ts,
                _auto_commit=False,
            )
            if outcome == "inserted":
                inserted += 1
            elif outcome == "updated":
                updated += 1
            else:
                unchanged += 1

        if prune_deleted:
            existing_md_rows = self._conn.execute(
                "SELECT atom_id, source_path FROM atoms WHERE source_path LIKE '%.md'"
            ).fetchall()
            for r in existing_md_rows:
                aid = str(r["atom_id"])
                if aid not in seen_ids:
                    self._delete_atom_internal(aid)
                    pruned += 1

        self._conn.commit()
        total_atoms = int(self._conn.execute("SELECT COUNT(*) FROM atoms").fetchone()[0])
        total_fts = int(self._conn.execute("SELECT COUNT(*) FROM atoms_fts").fetchone()[0])
        total_edges = int(self._conn.execute("SELECT COUNT(*) FROM atom_edges").fetchone()[0])

        return {
            "inserted": inserted,
            "updated": updated,
            "unchanged": unchanged,
            "pruned": pruned,
            "total_atoms": total_atoms,
            "total_fts": total_fts,
            "total_edges": total_edges,
        }

    def recall_for_intent(
        self,
        query: str,
        lane: Optional[str] = None,
        max_items: int = 3,
        max_bytes: int = 600,
    ) -> List[Dict[str, object]]:
        """FTS5 字面+中文切片召回 + 1 跳图扩展 + 置信度与代谢分重排，严格 Top 3 且 `<= max_bytes`。"""
        if max_items <= 0 or max_bytes <= 2:
            return []

        match_expr = build_fts_match_query(query)
        fts_raw_scores: Dict[str, float] = {}

        if match_expr:
            rows = self._conn.execute(
                """
                SELECT atom_id, -bm25(atoms_fts, 0.0, 3.0, 1.5, 1.0) AS raw_bm25
                FROM atoms_fts
                WHERE atoms_fts MATCH ?
                ORDER BY bm25(atoms_fts, 0.0, 3.0, 1.5, 1.0) ASC
                LIMIT 24
                """,
                (match_expr,),
            ).fetchall()
            for r in rows:
                fts_raw_scores[str(r["atom_id"])] = max(0.01, float(r["raw_bm25"]))

        if not fts_raw_scores:
            if lane:
                fallback_rows = self._conn.execute(
                    "SELECT atom_id FROM atoms WHERE domain = ? ORDER BY success_score DESC, updated_at DESC LIMIT ?",
                    (lane, max_items * 2),
                ).fetchall()
            else:
                fallback_rows = self._conn.execute(
                    "SELECT atom_id FROM atoms ORDER BY success_score DESC, updated_at DESC LIMIT ?",
                    (max_items * 2),
                ).fetchall()
            for idx, r in enumerate(fallback_rows):
                fts_raw_scores[str(r["atom_id"])] = 1.0 / (idx + 1)

        if not fts_raw_scores:
            return []

        max_bm25 = max(fts_raw_scores.values()) or 1.0
        seed_norm: Dict[str, float] = {
            aid: (sc / max_bm25) for aid, sc in fts_raw_scores.items()
        }

        # 1 跳 atom_edges 图扩展（出边 + 入边双向传播）
        seed_ids = tuple(seed_norm.keys())
        placeholders = ",".join("?" for _ in seed_ids)
        edge_rows = self._conn.execute(
            f"""
            SELECT src_id, dst_id, rel_type
            FROM atom_edges
            WHERE src_id IN ({placeholders}) OR dst_id IN ({placeholders})
            """,
            seed_ids + seed_ids,
        ).fetchall()

        hop1_scores: Dict[str, float] = {}
        for er in edge_rows:
            src = str(er["src_id"])
            dst = str(er["dst_id"])
            if src in seed_norm and dst not in seed_norm:
                propagated = seed_norm[src] * 0.72
                if propagated > hop1_scores.get(dst, 0.0):
                    hop1_scores[dst] = propagated
            if dst in seed_norm and src not in seed_norm:
                propagated = seed_norm[dst] * 0.68
                if propagated > hop1_scores.get(src, 0.0):
                    hop1_scores[src] = propagated

        candidate_ids = tuple(dict.fromkeys(list(seed_norm.keys()) + list(hop1_scores.keys())))
        cand_ph = ",".join("?" for _ in candidate_ids)
        atom_rows = self._conn.execute(
            f"""
            SELECT atom_id, title, domain, atom_type, confidence, body, recall_count, success_score
            FROM atoms
            WHERE atom_id IN ({cand_ph})
            """,
            candidate_ids,
        ).fetchall()

        ranked: List[Dict[str, object]] = []
        for ar in atom_rows:
            aid = str(ar["atom_id"])
            rel_score = seed_norm.get(aid, hop1_scores.get(aid, 0.0))
            conf_w = _confidence_to_float(str(ar["confidence"]))
            rcount = int(ar["recall_count"])
            # 新原子(recall_count==0)赋予中性代谢权重 0.5，使实证失败(score<0.5)原子排名低于新原子，实证成功(>0.5)高于新原子
            succ_w = 0.5 if rcount == 0 else max(0.0, min(1.0, float(ar["success_score"])))
            lane_bonus = 1.0 if (lane and str(ar["domain"]) == lane) else 0.0

            final_score = (
                rel_score * 0.55
                + conf_w * 0.20
                + succ_w * 0.17
                + lane_bonus * 0.08
            )
            ranked.append(
                {
                    "atom_id": aid,
                    "title": str(ar["title"]),
                    "domain": str(ar["domain"]),
                    "confidence": str(ar["confidence"]),
                    "body": str(ar["body"]),
                    "via": "fts" if aid in seed_norm else "hop1",
                    "final_score": final_score,
                }
            )

        ranked.sort(key=lambda item: (-float(item["final_score"]), str(item["atom_id"])))  # type: ignore[arg-type]
        packed = _pack_within_utf8_budget(ranked, max_items=max_items, max_bytes=max_bytes)

        # 登记召回命中（尚未经过 record_outcome 的新原子以 0.5 中性先验初始化，避免被 90 天零召回误杀）
        if packed:
            for item in packed:
                aid = str(item["id"])
                row = self._conn.execute(
                    "SELECT recall_count, success_score FROM atoms WHERE atom_id = ?",
                    (aid,),
                ).fetchone()
                if row is not None:
                    prev_c = int(row["recall_count"])
                    new_s = 0.5 if prev_c == 0 else float(row["success_score"])
                    self._conn.execute(
                        "UPDATE atoms SET recall_count = ?, success_score = ? WHERE atom_id = ?",
                        (prev_c + 1, new_s, aid),
                    )
            self._conn.commit()

        return packed

    def record_outcome(self, atom_ids: Iterable[str], succeeded: bool) -> int:
        """根据任务实跑成败更新知识原子的 `recall_count` 与 `success_score` 代谢打分。"""
        outcome_val = 1.0 if succeeded else 0.0
        updated = 0
        for aid in dict.fromkeys(atom_ids):
            row = self._conn.execute(
                "SELECT recall_count, success_score FROM atoms WHERE atom_id = ?",
                (aid,),
            ).fetchone()
            if row is None:
                continue
            prev_count = int(row["recall_count"])
            prev_score = float(row["success_score"])
            new_count = prev_count + 1
            new_score = round((prev_count * prev_score + outcome_val) / new_count, 6)
            self._conn.execute(
                "UPDATE atoms SET recall_count = ?, success_score = ? WHERE atom_id = ?",
                (new_count, new_score, aid),
            )
            updated += 1
        self._conn.commit()
        return updated

    def stale_atoms(self, days: int = 90, now: Optional[float] = None) -> List[Dict[str, object]]:
        """输出超过 `days` 天且长期零召回（或已有召回但实证成功率极低 `<= 0.1`）的降级候选清单。"""
        ref_now = float(now if now is not None else time.time())
        cutoff = ref_now - float(days) * 86400.0
        rows = self._conn.execute(
            """
            SELECT atom_id, title, domain, confidence, recall_count, success_score, updated_at
            FROM atoms
            WHERE updated_at <= ?
              AND (recall_count = 0 OR (recall_count > 0 AND success_score <= 0.1))
            ORDER BY updated_at ASC, atom_id ASC
            """,
            (cutoff,),
        ).fetchall()

        results: List[Dict[str, object]] = []
        for r in rows:
            age_days = round((ref_now - float(r["updated_at"])) / 86400.0, 2)
            reason = "zero_recall" if int(r["recall_count"]) == 0 else "chronic_low_success"
            results.append(
                {
                    "atom_id": str(r["atom_id"]),
                    "title": str(r["title"]),
                    "domain": str(r["domain"]),
                    "confidence": str(r["confidence"]),
                    "age_days": age_days,
                    "reason": reason,
                    "recommended_action": "downgrade_confidence",
                }
            )
        return results

    def detect_conflicts(self, domain: Optional[str] = None) -> List[Dict[str, object]]:
        """检测同域内主题词高度重合但结论极性相反（如“严禁/不允许” vs “必须/推荐”）的候选冲突对。"""
        if domain is not None:
            rows = self._conn.execute(
                "SELECT atom_id, title, domain, body FROM atoms WHERE domain = ? ORDER BY atom_id ASC",
                (domain,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT atom_id, title, domain, body FROM atoms ORDER BY domain ASC, atom_id ASC"
            ).fetchall()

        by_domain: Dict[str, List[Dict[str, object]]] = {}
        for r in rows:
            full_text = f"{r['title']} {r['body']}"
            polarity = _detect_polarity(full_text)
            if polarity == "neutral":
                continue
            terms = _extract_topic_terms(full_text)
            if not terms:
                continue
            dom = str(r["domain"])
            by_domain.setdefault(dom, []).append(
                {
                    "atom_id": str(r["atom_id"]),
                    "title": str(r["title"]),
                    "polarity": polarity,
                    "terms": terms,
                }
            )

        conflicts: List[Dict[str, object]] = []
        for dom, items in by_domain.items():
            n = len(items)
            for i in range(n):
                for j in range(i + 1, n):
                    a = items[i]
                    b = items[j]
                    if a["polarity"] == b["polarity"]:
                        continue
                    ta: Set[str] = a["terms"]  # type: ignore[assignment]
                    tb: Set[str] = b["terms"]  # type: ignore[assignment]
                    shared = sorted(ta & tb)
                    if len(shared) < 2:
                        continue
                    min_sz = min(len(ta), len(tb))
                    overlap_ratio = len(shared) / min_sz if min_sz > 0 else 0.0
                    if overlap_ratio >= 0.34:
                        conflicts.append(
                            {
                                "domain": dom,
                                "atom_a": a["atom_id"],
                                "atom_b": b["atom_id"],
                                "polarity_a": a["polarity"],
                                "polarity_b": b["polarity"],
                                "similarity": round(overlap_ratio, 3),
                                "shared_terms": shared,
                            }
                        )

        conflicts.sort(key=lambda c: (-float(c["similarity"]), str(c["atom_a"]), str(c["atom_b"])))  # type: ignore[arg-type]
        return conflicts
