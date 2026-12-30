"""VesperOS 无障碍手机单页指挥舱渲染器 (`04_cockpit/cockpit_ui.py`)。

纯内联、零外链 HTML 生成器，将以下四项核心状态合一呈现在大字大按钮单页界面中：
1. 晨间唯一胜出成品（Morning Champion Deliverable）
2. 固定 7 行唯一决策卡（强校验拦截半成品或选择题）
3. 10 分钟瞬时撤回列表（Undo Journal 倒计时与一键撤回）
4. 确定性授权信封（MandateEnvelope 哈希锁定清单与红灯拍板 / 急停按钮）
"""

from __future__ import annotations

import html
import importlib.util
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Optional, Sequence, Union


def _load_sibling_decision_card() -> Any:
    alias = "vesper_decision_card"
    if alias in sys.modules:
        return sys.modules[alias]
    target = Path(__file__).resolve().parent / "decision_card.py"
    spec = importlib.util.spec_from_file_location(alias, str(target))
    if spec is None or spec.loader is None:
        raise ImportError(f"无法加载同级模块: {target}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


_dc = _load_sibling_decision_card()

# 精确检测远程网络协议、CSS @import 以及属性/url() 中的协议相对外链 `//host`，不误伤正文转义的本地 `file:///`
_EXTERNAL_URL_RE = re.compile(
    r"(?:(?:https?|wss?|ftp)://|@import\b|(?:src|href|action|poster)\s*=\s*[\"']?\s*//|url\(\s*[\"']?\s*//)",
    re.IGNORECASE,
)

_INLINE_CSS = """
:root {
  color-scheme: light dark;
  --bg-page: #f6f5f1;
  --bg-card: #ffffff;
  --bg-subtle: #eceae3;
  --fg-primary: #15171a;
  --fg-secondary: #454a52;
  --border-color: #cfc9bc;
  --accent-green: #0d6e4f;
  --accent-green-fg: #ffffff;
  --accent-amber: #945800;
  --accent-amber-bg: #fff4db;
  --accent-red: #b42318;
  --accent-red-fg: #ffffff;
  --focus-ring: #005fcc;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg-page: #0f1318;
    --bg-card: #181e26;
    --bg-subtle: #222b36;
    --fg-primary: #f2f4f7;
    --fg-secondary: #b6c0ce;
    --border-color: #344050;
    --accent-green: #178a63;
    --accent-green-fg: #ffffff;
    --accent-amber: #f5b841;
    --accent-amber-bg: #2e2412;
    --accent-red: #d9382c;
    --accent-red-fg: #ffffff;
    --focus-ring: #68a8ff;
  }
}
* {
  box-sizing: border-box;
}
body {
  margin: 0;
  padding: 16px;
  background: var(--bg-page);
  color: var(--fg-primary);
  font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Hiragino Sans GB", sans-serif;
  font-size: 19px;
  line-height: 1.65;
}
.cockpit-shell {
  max-width: 680px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.cockpit-header {
  padding: 16px 18px;
  background: var(--bg-card);
  border: 2px solid var(--border-color);
  border-radius: 14px;
}
.cockpit-title {
  margin: 0 0 6px 0;
  font-size: 26px;
  font-weight: 700;
  letter-spacing: 0.01em;
}
.cockpit-sub {
  margin: 0;
  color: var(--fg-secondary);
  font-size: 18px;
}
.panel {
  padding: 18px;
  background: var(--bg-card);
  border: 2px solid var(--border-color);
  border-radius: 14px;
}
.panel-heading {
  margin: 0 0 12px 0;
  font-size: 22px;
  font-weight: 700;
}
.deliverable-box {
  padding: 14px;
  background: var(--bg-subtle);
  border-radius: 10px;
  margin-bottom: 12px;
}
.deliverable-title {
  margin: 0 0 6px 0;
  font-size: 21px;
  font-weight: 700;
}
.meta-pill {
  display: inline-block;
  padding: 4px 10px;
  border-radius: 8px;
  background: var(--accent-amber-bg);
  color: var(--accent-amber);
  font-size: 16px;
  font-weight: 600;
}
.decision-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.decision-row {
  padding: 12px 14px;
  background: var(--bg-subtle);
  border-radius: 10px;
  font-size: 19px;
  word-break: break-word;
}
.action-bar {
  display: flex;
  flex-direction: column;
  gap: 12px;
  margin-top: 14px;
}
.touch-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 100%;
  min-height: 54px;
  min-width: 54px;
  padding: 12px 18px;
  font-size: 20px;
  font-weight: 700;
  border-radius: 12px;
  border: 2px solid transparent;
  cursor: pointer;
  text-align: center;
}
.touch-btn:focus-visible {
  outline: 4px solid var(--focus-ring);
  outline-offset: 2px;
}
.btn-approve {
  background: var(--accent-green);
  color: var(--accent-green-fg);
}
.btn-undo {
  background: var(--bg-subtle);
  color: var(--fg-primary);
  border-color: var(--border-color);
}
.btn-danger {
  background: var(--accent-red);
  color: var(--accent-red-fg);
}
.undo-list, .grant-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.undo-item, .grant-item {
  padding: 14px;
  background: var(--bg-subtle);
  border-radius: 10px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.mono-code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 16px;
  word-break: break-all;
  color: var(--fg-secondary);
}
.status-feedback {
  margin-top: 10px;
  padding: 12px;
  border-radius: 10px;
  background: var(--bg-subtle);
  font-size: 18px;
  font-weight: 600;
}
""".strip()

_INLINE_JS = """
(function () {
  var statusBox = document.getElementById("cockpit-live-status");
  function announce(msg) {
    if (statusBox) {
      statusBox.textContent = msg;
    }
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("button[data-cockpit-action]");
    if (!btn) { return; }
    var act = btn.getAttribute("data-cockpit-action") || "";
    var ref = btn.getAttribute("data-target-id") || "";
    announce("已登记指令：" + act + (ref ? " (" + ref + ")" : ""));
  });
})();
""".strip()


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def assert_zero_external_links(html_doc: str) -> None:
    """确保渲染出的 HTML 严格零外部网络链接引用。"""
    if _EXTERNAL_URL_RE.search(html_doc):
        raise ValueError("指挥舱 HTML 检测到禁止的外部链接引用")


def render_cockpit_html(
    *,
    deliverable: Mapping[str, object],
    decision_card: Union[Any, str],
    undo_items: Optional[Sequence[Mapping[str, object]]] = (),
    envelope: Optional[Mapping[str, object]] = None,
    attention_shield_summary: Optional[Union[str, Mapping[str, object]]] = None,
    page_title: str = "夜航 VesperOS 晨间指挥舱",
) -> str:
    """将唯一成品、决策卡、注意力防火墙摘要、10 分钟撤回列表与授权信封渲染为纯内联无障碍单页 HTML。"""
    verdict = _dc.validate_decision_card(decision_card)
    if not verdict.valid:
        raise _dc.DecisionCardError(f"{verdict.status}: {'; '.join(verdict.reasons)}")

    if hasattr(decision_card, "to_lines") and callable(getattr(decision_card, "to_lines", None)):
        card_lines = decision_card.to_lines()
    else:
        card_lines = [ln for ln in str(decision_card).splitlines() if ln.strip()]

    shield_section_html = ""
    effective_shield: Optional[Union[str, Mapping[str, object]]] = attention_shield_summary
    if effective_shield is None and hasattr(decision_card, "attention_shield_summary"):
        effective_shield = getattr(decision_card, "attention_shield_summary", None)
    if effective_shield is not None:
        cleaned_summary = _dc.format_attention_shield_summary(effective_shield)
        shield_errors = _dc._validate_shield_field(cleaned_summary)
        if shield_errors:
            raise _dc.DecisionCardError(f"{_dc.CARD_INVALID}: {' / '.join(shield_errors)}")
        if cleaned_summary:
            shield_meta_html = ""
            if isinstance(effective_shield, Mapping):
                blocked_cnt, escalated_cnt = _dc.attention_shield_counts(effective_shield)
                recent_cats = effective_shield.get("recent_categories") or []
                cats_text = (
                    "、".join(_esc(_dc.format_attention_shield_summary(str(c))) for c in recent_cats[:5])
                    if isinstance(recent_cats, Sequence) and not isinstance(recent_cats, str) and recent_cats
                    else "无"
                )
                shield_meta_html = (
                    f'\n        <p class="mono-code">后台拦截转交：{blocked_cnt} 件 ｜ '
                    f'放行红灯：{escalated_cnt} 件 ｜ 最近类别：{cats_text}</p>'
                )
            shield_section_html = (
                '\n    <section class="panel" aria-labelledby="sec-shield">\n'
                '      <h2 id="sec-shield" class="panel-heading">G7 人类注意力防火墙摘要</h2>\n'
                '      <div class="deliverable-box">\n'
                f'        <p>{_esc(cleaned_summary)}</p>{shield_meta_html}\n'
                '      </div>\n'
                '    </section>\n'
            )

    deliv_map = deliverable or {}
    deliv_title = _esc(deliv_map.get("title") or "晨间唯一胜出成品")
    deliv_summary = _esc(deliv_map.get("summary") or "无摘要")
    deliv_artifact = _esc(deliv_map.get("artifact_rel") or "morning_pack/champion_output.md")
    deliv_score = _esc(deliv_map.get("score") if deliv_map.get("score") is not None else "1.00")

    card_rows_html = "\n".join(
        f'        <li class="decision-row">{_esc(line)}</li>' for line in card_lines
    )

    safe_undo_items = list(undo_items) if undo_items is not None else []
    if safe_undo_items:
        undo_blocks = []
        for item in safe_undo_items:
            aid = _esc(item.get("action_id") or "act_unknown")
            tpath = _esc(item.get("target_path") or "workspace/target")
            cmode = _esc(item.get("clone_mode") or "apfs_clonefile")
            ttl_sec = _esc(item.get("remaining_seconds") if item.get("remaining_seconds") is not None else 600)
            undo_blocks.append(
                f'        <li class="undo-item">\n'
                f'          <div><strong>动作 ID：</strong>{aid}（剩余 {ttl_sec} 秒可撤回）</div>\n'
                f'          <div class="mono-code">目标：{tpath} ｜ 模式：{cmode}</div>\n'
                f'          <button type="button" class="touch-btn btn-undo" '
                f'data-cockpit-action="undo_snapshot" data-target-id="{aid}" '
                f'aria-label="立即撤回动作 {aid}">10 分钟一键瞬时撤回</button>\n'
                f"        </li>"
            )
        undo_html = '<ul class="undo-list">\n' + "\n".join(undo_blocks) + "\n      </ul>"
    else:
        undo_html = '<p class="cockpit-sub">当前 10 分钟窗口内无待撤回写操作。</p>'

    env_map = envelope or {}
    env_id = _esc(env_map.get("envelope_id") or "env_unset")
    issuer = _esc(env_map.get("issuer") or "human-cockpit")
    kill_all = bool(env_map.get("kill_all", False))
    kill_badge = "已触发全局急停 (KILL_ALL)" if kill_all else "正常受控运行中"
    raw_grants = env_map.get("grants")
    grants: Sequence[Mapping[str, object]] = list(raw_grants) if raw_grants is not None else []

    grant_blocks = []
    for grant in grants:
        g_act = _esc(grant.get("action") or "unknown_action")
        g_tgt = _esc(grant.get("target") or "workspace/unknown")
        g_sha = _esc(grant.get("content_sha256") or ("0" * 64))
        grant_blocks.append(
            f'        <li class="grant-item">\n'
            f"          <div><strong>授权动作：</strong>{g_act} → <code>{g_tgt}</code></div>\n"
            f'          <div class="mono-code">SHA-256：{g_sha}</div>\n'
            f"        </li>"
        )
    grants_html = (
        '<ul class="grant-list">\n' + "\n".join(grant_blocks) + "\n      </ul>"
        if grant_blocks
        else '<p class="cockpit-sub">当前信封无待签发红灯哈希条目。</p>'
    )

    doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;">
  <title>{_esc(page_title)}</title>
  <style>
{_INLINE_CSS}
  </style>
</head>
<body>
  <main class="cockpit-shell" role="main" aria-label="夜航无障碍手机指挥舱">
    <header class="cockpit-header">
      <h1 class="cockpit-title">{_esc(page_title)}</h1>
      <p class="cockpit-sub">只做三件事：说目标 · 做审美 · 拍红灯</p>
      <div id="cockpit-live-status" class="status-feedback" role="status" aria-live="polite">就绪：等待人工审阅唯一推荐成品</div>
    </header>

    <section class="panel" aria-labelledby="sec-champion">
      <h2 id="sec-champion" class="panel-heading">一、晨间唯一胜出成品</h2>
      <div class="deliverable-box">
        <p class="deliverable-title">{deliv_title}</p>
        <p>{deliv_summary}</p>
        <p class="mono-code">成品路径：{deliv_artifact}</p>
        <span class="meta-pill">神谕核验得分：{deliv_score}</span>
      </div>
    </section>

    <section class="panel" aria-labelledby="sec-card">
      <h2 id="sec-card" class="panel-heading">二、7 行唯一决策卡</h2>
      <ol class="decision-list">
{card_rows_html}
      </ol>
      <div class="action-bar">
        <button type="button" class="touch-btn btn-approve" data-cockpit-action="approve_recommendation" data-target-id="{env_id}">拍板采纳唯一推荐</button>
      </div>
    </section>
{shield_section_html}
    <section class="panel" aria-labelledby="sec-undo">
      <h2 id="sec-undo" class="panel-heading">三、10 分钟瞬时撤回窗口</h2>
      {undo_html}
    </section>

    <section class="panel" aria-labelledby="sec-envelope">
      <h2 id="sec-envelope" class="panel-heading">四、确定性授权信封与红灯总闸</h2>
      <p><strong>信封编号：</strong>{env_id} ｜ <strong>签发端：</strong>{issuer} ｜ <strong>状态：</strong>{kill_badge}</p>
      {grants_html}
      <div class="action-bar">
        <button type="button" class="touch-btn btn-approve" data-cockpit-action="sign_redline_envelope" data-target-id="{env_id}">显式放行本信封锁定动作</button>
        <button type="button" class="touch-btn btn-danger" data-cockpit-action="trigger_kill_all" data-target-id="{env_id}">全局急停 (TRIGGER KILL ALL)</button>
      </div>
    </section>
  </main>
  <script>
{_INLINE_JS}
  </script>
</body>
</html>
"""
    assert_zero_external_links(doc)
    return doc
