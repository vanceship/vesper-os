"""VesperOS 7 行唯一决策卡与本地语音播报合成器 (`04_cockpit/decision_card.py`)。

核心约束：
1. 固定渲染 7 行唯一决策卡（① 唯一推荐 ~ ⑦ 一键动作）；
2. 强校验拦截任何半成品占位词或把选择题甩给人类的多选一话术（判 `CARD_INVALID`）；
3. 参数化安全调用 macOS `/usr/bin/say`（严禁 `shell=True`，并剥离 `[[...]]` 嵌入式语音控制指令）输出 `.aiff` 短语音文件。
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

CARD_VALID = "CARD_VALID"
CARD_INVALID = "CARD_INVALID"

MAX_CARD_LINES = 10
SHIELD_ROW_PREFIX = "⑧ 注意力防火墙："

SAY_BINARY = "/usr/bin/say"

CARD_ROW_PREFIXES: Tuple[str, ...] = (
    "① 唯一推荐：",
    "② 不做的反事实：",
    "③ 口径与数据时点：",
    "④ 证据指针：",
    "⑤ 未验证项：",
    "⑥ 红灯判定：",
    "⑦ 一键动作：",
)

_UNICODE_LINE_SEP_RE = re.compile(r"[\r\n\t\u0085\u2028\u2029]+")

# 半成品占位词检测正则（含行内或句尾 `...` / `……` 未完结省略占位）
_HALF_BAKED_RE = re.compile(
    r"(?:\bTODO\b|\bTBD\b|\bFIXME\b|\bWIP\b|<placeholder>|\[待填\]|待补充|待定|未完成|半成品|暂缺|\.{3,}|…{2,})",
    re.IGNORECASE,
)

_CHOICE_LABEL = r"[A-Za-z1-9一二三四五六七八九甲乙丙丁]"

# 选择题/甩锅给人类多选一话术检测正则（全覆盖英文字母、阿拉伯数字、中文数词与天干）
_MULTIPLE_CHOICE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(rf"请(?:选|挑|定)\s*{_CHOICE_LABEL}\s*(?:或|还是|或者|/)\s*{_CHOICE_LABEL}", re.IGNORECASE),
    re.compile(rf"选\s*{_CHOICE_LABEL}\s*(?:还是|或者|或|/)\s*{_CHOICE_LABEL}", re.IGNORECASE),
    re.compile(
        rf"(?:方案|选项|路径|策略)\s*{_CHOICE_LABEL}.*(?:方案|选项|路径|策略)\s*{_CHOICE_LABEL}",
        re.IGNORECASE,
    ),
    re.compile(r"\boption\s*[a1]\b.*\boption\s*[b2]\b", re.IGNORECASE),
    re.compile(
        r"(?:二选一|三选一|多选一|请从以下.*选择|由你决定(?:选|用)?哪个|请决定(?:选|用)?哪个|请问(?:选|用)哪个|请选择方案|自行选择)"
    ),
    re.compile(r"[A-C]\s*/\s*[B-D]\s*选"),
)

_SAFE_VOICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _().,\u4e00-\u9fff-]{0,63}$")


class DecisionCardError(ValueError):
    """决策卡校验不通过或语音合成参数非法时抛出的异常。"""


def format_attention_shield_summary(summary: Union[str, Mapping[str, Any]]) -> str:
    """将注意力防火墙摘要（字符串或统计字典）清洗为单行安全文本，剥离 Unicode 行分隔符。"""
    if isinstance(summary, Mapping):
        if isinstance(summary.get("summary_text"), str) and str(summary["summary_text"]).strip():
            raw = str(summary["summary_text"])
        else:
            blocked, escalated = attention_shield_counts(summary)
            cats = summary.get("recent_categories") or []
            cat_str = "、".join(str(c) for c in cats[:3]) if isinstance(cats, Sequence) and not isinstance(cats, str) else ""
            detail = f"（最近类别：{cat_str}）" if cat_str else ""
            raw = f"后台拦截{blocked}件非红灯上报并转交协调器{detail}，放行红灯{escalated}件"
    elif isinstance(summary, str):
        raw = summary
    else:
        raise DecisionCardError(f"{CARD_INVALID}: 注意力防火墙摘要必须为字符串或统计对象")
    cleaned = _UNICODE_LINE_SEP_RE.sub(" ", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def attention_shield_counts(summary: Mapping[str, Any]) -> Tuple[int, int]:
    counts = []
    for field in ("blocked_count", "escalated_count"):
        value = summary.get(field, 0)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise DecisionCardError(f"{CARD_INVALID}: 注意力防火墙字段 {field} 必须为非负整数")
        counts.append(value)
    return counts[0], counts[1]


@dataclasses.dataclass(frozen=True)
class DecisionCard:
    """固定 7 行唯一决策卡数据结构（可选附加第 8 行注意力防火墙摘要，总行数严格 <= 10）。"""

    recommendation: str
    counterfactual: str
    scope_as_of: str
    evidence_ptr: str
    unverified: str
    red_light_verdict: str
    one_click_action: str
    attention_shield_summary: Optional[str] = None

    def fields_in_order(self) -> Tuple[str, str, str, str, str, str, str]:
        return (
            self.recommendation,
            self.counterfactual,
            self.scope_as_of,
            self.evidence_ptr,
            self.unverified,
            self.red_light_verdict,
            self.one_click_action,
        )

    def to_lines(self) -> List[str]:
        values = self.fields_in_order()
        lines = [f"{prefix}{val.strip()}" for prefix, val in zip(CARD_ROW_PREFIXES, values)]
        if self.attention_shield_summary is not None:
            cleaned_shield = format_attention_shield_summary(self.attention_shield_summary)
            if cleaned_shield:
                lines.append(f"{SHIELD_ROW_PREFIX}{cleaned_shield}")
        return lines

    def render(self) -> str:
        text = "\n".join(self.to_lines())
        verdict = validate_decision_card(self)
        if not verdict.valid:
            raise DecisionCardError(f"{verdict.status}: {'; '.join(verdict.reasons)}")
        return text


@dataclasses.dataclass(frozen=True)
class CardValidationResult:
    """决策卡强校验结果。"""

    valid: bool
    status: str
    reasons: Tuple[str, ...] = ()


def _validate_raw_fields(fields: Sequence[str]) -> List[str]:
    errors: List[str] = []
    if len(fields) != 7:
        errors.append(f"决策卡必须严格包含 7 行，实际收到 {len(fields)} 行")
        return errors

    for idx, val in enumerate(fields, start=1):
        if not isinstance(val, str):
            errors.append(f"第 {idx} 行字段必须为字符串")
            continue
        if val and val.splitlines() != [val]:
            errors.append(f"第 {idx} 行字段内部严禁包含换行符")
        stripped = val.strip()
        if not stripped:
            errors.append(f"第 {idx} 行内容为空")
            continue
        if _HALF_BAKED_RE.search(stripped):
            errors.append(f"第 {idx} 行包含半成品占位词: {stripped}")
        for pat in _MULTIPLE_CHOICE_PATTERNS:
            if pat.search(stripped):
                errors.append(f"第 {idx} 行违反唯一推荐原则（出现选择题话术）: {stripped}")
                break
    return errors


def _is_card_object(obj: object) -> bool:
    return isinstance(obj, DecisionCard) or (
        hasattr(obj, "fields_in_order")
        and callable(getattr(obj, "fields_in_order", None))
        and hasattr(obj, "to_lines")
        and callable(getattr(obj, "to_lines", None))
    )


def _validate_shield_field(val: str) -> List[str]:
    errors: List[str] = []
    if val and val.splitlines() != [val]:
        errors.append("第 8 行注意力防火墙摘要内部严禁包含换行或 Unicode 分隔符")
    stripped = val.strip()
    if not stripped:
        errors.append("第 8 行注意力防火墙摘要内容为空")
        return errors
    if _HALF_BAKED_RE.search(stripped):
        errors.append(f"第 8 行注意力防火墙摘要包含半成品占位词: {stripped}")
    for pat in _MULTIPLE_CHOICE_PATTERNS:
        if pat.search(stripped):
            errors.append(f"第 8 行注意力防火墙摘要违反唯一推荐原则: {stripped}")
            break
    return errors


def validate_decision_card(card_or_text: Union[DecisionCard, str]) -> CardValidationResult:
    """校验 7 行唯一决策卡（支持可选第 8 行注意力防火墙摘要，硬上限 <= 10 行），发现半成品、行数不符或选择题一律返回 `CARD_INVALID`。"""
    errors: List[str] = []

    if _is_card_object(card_or_text):
        raw_fields = card_or_text.fields_in_order()  # type: ignore[union-attr]
        errors.extend(_validate_raw_fields(raw_fields))
        shield_val = getattr(card_or_text, "attention_shield_summary", None)
        if shield_val is not None:
            try:
                cleaned = format_attention_shield_summary(shield_val)
            except DecisionCardError as exc:
                errors.append(str(exc))
            else:
                errors.extend(_validate_shield_field(cleaned))
        if not errors:
            total_lines = len(card_or_text.to_lines())  # type: ignore[union-attr]
            if total_lines > MAX_CARD_LINES:
                errors.append(f"决策卡总行数超过硬上限 {MAX_CARD_LINES} 行，实际 {total_lines} 行")
    elif isinstance(card_or_text, str):
        raw_lines = card_or_text.splitlines()
        lines = [ln for ln in raw_lines if ln.strip() != ""]
        if len(lines) != len(raw_lines) or not (7 <= len(lines) <= MAX_CARD_LINES):
            errors.append(
                f"决策卡文本必须为 7~{MAX_CARD_LINES} 行无空行，实际总行数 {len(raw_lines)}"
            )
        elif len(lines) > 8:
            errors.append(f"决策卡文本仅允许 7 行核心字段及可选第 8 行注意力防火墙摘要，实际 {len(lines)} 行")
        else:
            extracted: List[str] = []
            for idx, (line, expected_prefix) in enumerate(zip(lines[:7], CARD_ROW_PREFIXES), start=1):
                if not line.startswith(expected_prefix):
                    errors.append(f"第 {idx} 行前缀不匹配，期望以 '{expected_prefix}' 开头")
                    extracted.append("")
                else:
                    extracted.append(line[len(expected_prefix) :])
            if len(lines) == 8:
                shield_line = lines[7]
                if not shield_line.startswith(SHIELD_ROW_PREFIX):
                    errors.append(f"第 8 行前缀不匹配，期望以 '{SHIELD_ROW_PREFIX}' 开头")
                else:
                    errors.extend(_validate_shield_field(shield_line[len(SHIELD_ROW_PREFIX) :]))
            if not errors:
                errors.extend(_validate_raw_fields(extracted))
    else:
        errors.append("输入类型必须是 DecisionCard 或 str")

    if errors:
        return CardValidationResult(valid=False, status=CARD_INVALID, reasons=tuple(errors))
    return CardValidationResult(valid=True, status=CARD_VALID, reasons=())


def render_decision_card(
    card: DecisionCard,
    *,
    attention_shield_summary: Optional[Union[str, Mapping[str, Any]]] = None,
) -> str:
    """强校验并渲染唯一决策卡纯文本（默认 7 行，传入注意力防火墙摘要时为 8 行，严格 <= 10 行）。"""
    effective_card = card
    if attention_shield_summary is not None:
        cleaned = format_attention_shield_summary(attention_shield_summary)
        effective_card = dataclasses.replace(card, attention_shield_summary=cleaned)
    verdict = validate_decision_card(effective_card)
    if not verdict.valid:
        raise DecisionCardError(f"{verdict.status}: {'; '.join(verdict.reasons)}")
    rendered_lines = effective_card.to_lines()
    if len(rendered_lines) > MAX_CARD_LINES:
        raise DecisionCardError(f"{CARD_INVALID}: 决策卡超过 {MAX_CARD_LINES} 行硬上限")
    return "\n".join(rendered_lines)


def sanitize_speech_text(raw: str) -> str:
    """剥离控制字符与 macOS Speech Synthesis `[[...]]` 嵌入控制指令（如 `[[slnc 999999]]`）。"""
    no_ctrl = re.sub(r"[\x00-\x1f\x7f]+", " ", raw)
    # 循环消除所有连续双括号以彻底阻断 [[slnc ...]] / [[volm ...]] 嵌套还原注入
    prev = None
    cleaned = no_ctrl
    while prev != cleaned:
        prev = cleaned
        cleaned = cleaned.replace("[[", " ").replace("]]", " ")
    return re.sub(r"\s+", " ", cleaned).strip()


def build_speech_script(card_or_text: Union[DecisionCard, str]) -> str:
    """将已校验通过的决策卡转为精炼安全的晨间语音播报词。"""
    verdict = validate_decision_card(card_or_text)
    if not verdict.valid:
        raise DecisionCardError(f"{verdict.status}: {'; '.join(verdict.reasons)}")

    if _is_card_object(card_or_text):
        lines = card_or_text.to_lines()  # type: ignore[union-attr]
    else:
        lines = str(card_or_text).splitlines()

    cleaned_segments = [sanitize_speech_text(ln) for ln in lines]
    # 前导空格防止任何意外破折号被 CLI 解析为开关选项
    return " 夜航晨间决策简报。" + "。".join(cleaned_segments)


def synthesize_card_speech(
    card_or_text: Union[DecisionCard, str],
    output_path: Union[str, Path],
    *,
    voice: Optional[str] = None,
    rate: int = 210,
    dry_run: bool = False,
) -> Dict[str, object]:
    """安全参数化调用 macOS `/usr/bin/say` 生成 `.aiff` 短语音文件（禁 `shell=True`）。"""
    script_text = build_speech_script(card_or_text)

    if not isinstance(rate, int) or isinstance(rate, bool) or not (60 <= rate <= 600):
        raise DecisionCardError(f"语速 rate 必须在 60~600 整数范围内，收到: {rate!r}")

    if voice is not None:
        if not isinstance(voice, str) or not _SAFE_VOICE_RE.match(voice):
            raise DecisionCardError(f"非法语音包名称: {voice!r}")

    out = Path(output_path)
    if out.suffix.lower() != ".aiff":
        raise DecisionCardError(f"输出音频后缀必须为 .aiff，收到: {out.name!r}")

    argv: List[str] = [SAY_BINARY]
    if voice is not None:
        argv.extend(["-v", voice])
    argv.extend(["-r", str(rate), "-o", str(out), script_text])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "argv": argv,
            "output_path": str(out),
            "bytes_written": 0,
        }

    out.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        argv,
        shell=False,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        err_msg = (proc.stderr or proc.stdout or "").strip()
        raise DecisionCardError(f"/usr/bin/say 合成失败 (code={proc.returncode}): {err_msg}")

    if not out.is_file() or out.stat().st_size <= 0:
        raise DecisionCardError("语音文件未生成或字节数为 0")

    return {
        "ok": True,
        "dry_run": False,
        "argv": argv,
        "output_path": str(out),
        "bytes_written": out.stat().st_size,
    }
