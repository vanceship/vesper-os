#!/usr/bin/env python3
"""Offline Retina visual renderer and Layer 2.5 architecture diagram generator for VesperOS.

Standalone Python 3.9+ utility (zero dependency on legacy python/00..08 modules,
pure ASCII source, zero outbound network access). Uses Playwright + Pillow + local
Chrome/Chromium to render high-DPI HTML blueprints with strict overflow auditing,
public-path/secret redaction checks, 200% zoom-crop inspection slices, and
deterministic SHA-256 sealing of docs/diagram_manifest.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_VERSION = "0.0.18"
POSITIONING_LABEL = "Layer 2.5 Bidirectional Chokepoint Customs"

CHROME_CANDIDATES: Tuple[str, ...] = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)

PRESETS: Dict[str, Dict[str, Any]] = {
    "architecture-16x9": {"width": 1600, "height": 900, "scale": 1.5},
    "architecture-3x4": {"width": 1080, "height": 1440, "scale": 1.5},
    "desktop-16x10": {"width": 1440, "height": 900, "scale": 1.5},
    "xhs-3x4": {"width": 1080, "height": 1440, "scale": 1.5},
    "video-16x9": {"width": 1920, "height": 1080, "scale": 1.0},
    "reel-9x16": {"width": 1080, "height": 1920, "scale": 1.0},
}

ALLOWED_SCHEMES = frozenset({"file", "data", "about"})

# Built via concatenation so repository privacy scanners never self-trigger on this script.
_P_USERS = "/" + "Users/"
_P_VOLUMES = "/" + "Volumes/"
_P_SK = "sk" + "-"
_P_AIZA = "AI" + "za"
_P_GHP = "gh" + "p_"
_P_GHO = "gh" + "o_"
_P_XOXB = "xox" + "b-"
_P_XOXP = "xox" + "p-"
_P_AKIA = "AK" + "IA"

BASE64_DATA_URI_RE = re.compile(r"data:[^\"\'\s>]+;base64,[A-Za-z0-9+/=]+")
PUBLIC_CHECK_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "local_path",
        re.compile(r"(?<![A-Za-z0-9_])(?:" + _P_USERS + r"|" + _P_VOLUMES + r")[^\s\"\'<>`]+"),
    ),
    (
        "email",
        re.compile(
            r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9.-])"
        ),
    ),
    ("cn_mobile", re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")),
    (
        "secret_prefix",
        re.compile(
            r"(?<![A-Za-z0-9_-])(?:"
            + _P_SK
            + r"(?:proj-|live-|test-)?[A-Za-z0-9_-]{8,}"
            + r"|"
            + _P_AIZA
            + r"[0-9A-Za-z_-]{8,}"
            + r"|"
            + _P_GHP
            + r"[0-9A-Za-z]{8,}"
            + r"|"
            + _P_GHO
            + r"[0-9A-Za-z]{8,}"
            + r"|"
            + _P_XOXB
            + r"[0-9A-Za-z-]{8,}"
            + r"|"
            + _P_XOXP
            + r"[0-9A-Za-z-]{8,}"
            + r"|"
            + _P_AKIA
            + r"[0-9A-Z]{8,}"
            + r")"
        ),
    ),
]

OVERFLOW_AUDIT_JS = r"""
() => {
  const viewportW = window.innerWidth;
  const viewportH = window.innerHeight;
  const doc = document.documentElement;
  const body = document.body;

  const overflow_x = (doc.scrollWidth > doc.clientWidth + 1)
    || (body ? body.scrollWidth > viewportW + 1 : false);
  const overflow_y = (doc.scrollHeight > doc.clientHeight + 1)
    || (body ? body.scrollHeight > viewportH + 1 : false);

  const skipTags = new Set(["SCRIPT", "STYLE", "TEMPLATE", "NOSCRIPT", "META", "LINK", "TITLE"]);
  const clipVals = new Set(["hidden", "clip", "scroll", "auto"]);
  const overflow_elements = [];

  if (body) {
    const nodes = body.querySelectorAll("*");
    for (const el of nodes) {
      if (overflow_elements.length >= 20) break;
      if (skipTags.has(el.tagName)) continue;
      if (el.closest('[aria-hidden="true"]') || el.closest('[data-allow-overflow="true"]')) continue;

      const cs = window.getComputedStyle(el);
      if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse") continue;
      if (parseFloat(cs.opacity) === 0) continue;
      if (cs.position === "fixed") continue;

      const rect = el.getBoundingClientRect();
      if (rect.width <= 0.5 || rect.height <= 0.5) continue;

      let effLeft = rect.left;
      let effTop = rect.top;
      let effRight = rect.right;
      let effBottom = rect.bottom;

      let anc = el.parentElement;
      while (anc && anc !== body && anc !== doc) {
        const acs = window.getComputedStyle(anc);
        const clipX = clipVals.has(acs.overflowX) || clipVals.has(acs.overflow);
        const clipY = clipVals.has(acs.overflowY) || clipVals.has(acs.overflow);
        if (clipX || clipY) {
          const ar = anc.getBoundingClientRect();
          if (clipX) {
            effLeft = Math.max(effLeft, ar.left);
            effRight = Math.min(effRight, ar.right);
          }
          if (clipY) {
            effTop = Math.max(effTop, ar.top);
            effBottom = Math.min(effBottom, ar.bottom);
          }
        }
        anc = anc.parentElement;
      }

      if (effRight <= effLeft + 0.5 || effBottom <= effTop + 0.5) continue;

      const edges = [];
      if (effLeft < -1) edges.push("left");
      if (effTop < -1) edges.push("top");
      if (effRight > viewportW + 1) edges.push("right");
      if (effBottom > viewportH + 1) edges.push("bottom");

      if (edges.length > 0) {
        const cls = (typeof el.className === "string")
          ? el.className.trim().split(/\s+/).slice(0, 3).join(".")
          : "";
        overflow_elements.push({
          tag: el.tagName.toLowerCase(),
          id: el.id || "",
          className: cls,
          edges,
          rect: {
            left: Math.round(effLeft * 10) / 10,
            top: Math.round(effTop * 10) / 10,
            right: Math.round(effRight * 10) / 10,
            bottom: Math.round(effBottom * 10) / 10,
          },
        });
      }
    }
  }

  return {
    viewport_width: viewportW,
    viewport_height: viewportH,
    doc_scroll_width: doc.scrollWidth,
    doc_client_width: doc.clientWidth,
    doc_scroll_height: doc.scrollHeight,
    doc_client_height: doc.clientHeight,
    overflow_x,
    overflow_y,
    overflow_elements,
  };
}
"""

ARCHITECTURE_COPY: Dict[str, Dict[str, Any]] = {
  "en": {
    "lang": "en",
    "top_pill": "\u2b21 VESPEROS v{VER} \u00b7 LAYER 2.5 BIDIRECTIONAL CHOKEPOINT CUSTOMS \u00b7 APACHE-2.0 / MIT",
    "title": "Local Layer 2.5 Customs & VTX Speculative Capability Transactions",
    "subtitle": "100% Pure-Rust single-engine binary \u00b7 Zero Python runtime \u00b7 4-group porcelain CLI \u00b7 \u201cUndo the agent\u2019s changes. Keep yours.\u201d",
    "pos_heading": "LAYER 2.5 POSITIONING",
    "pos_line1": "<b>Layer 2</b> = Agent Hosts \u00b7 <b>Layer 3</b> = Local OS &amp; Context Window",
    "pos_line2": "<b>Layer 2.5 (VesperOS)</b> = Outbound Guard + <b>VTX Speculative Tx</b> + Return Pager",
    "pos_bar_3x4": "<b>Positioning:</b> Layer 2 = Agent Hosts \u00b7 <b>Layer 2.5 (VesperOS)</b> = Outbound Guard + VTX Speculative Tx + Return Pager \u00b7 Layer 3 = Local OS &amp; Context",
    "l2_badge": "LAYER 2 \u00b7 HOSTS",
    "l2_title": "Pluggable AI Coding Agent Hosts",
    "l2_pill_16x9": "Native Approval Intact \u00b7 Zero Vendor Lock-In \u00b7 0 MCP Schema Tokens",
    "l2_pill_3x4": "Native Approval Intact \u00b7 0 MCP Schema Tokens",
    "hosts": [
      [
        "Claude Code",
        "PreToolUse / Stop"
      ],
      [
        "Codex CLI",
        "Hook / VTX / Exec"
      ],
      [
        "Cursor",
        "camelCase Hook"
      ],
      [
        "Antigravity",
        "Native Hook"
      ],
      [
        "Any JSON / CLI Host",
        "--protocol generic"
      ]
    ],
    "flows_16x9": [
      [
        "amber",
        "\u2193 Outbound Tool Inspection (G1-G8 + Stop)"
      ],
      [
        "blue",
        "\u21c4 VTX Capability Envelope + APFS CoW Undo + 19+1 MVCC Gate"
      ],
      [
        "emerald",
        "\u2191 Lossless CAS / Dual-FTS5 Log Fold &amp; Recall"
      ]
    ],
    "flows_3x4": [
      [
        "amber",
        "\u2193 Outbound G1-G8 Guard &amp; VTX Capability Envelope"
      ],
      [
        "emerald",
        "\u2191 CoW MVCC Undo + &lt;= 1.4 KB / 2.4 KB CAS Anchors"
      ]
    ],
    "l25_badge": "\u2b21 LAYER 2.5",
    "l25_title_16x9": "VESPEROS PURE-RUST SINGLE-ENGINE CUSTOMS &amp; VTX",
    "l25_title_3x4": "VESPEROS PURE-RUST CUSTOMS &amp; VTX",
    "l25_tag1": "v{VER}: 100% Pure-Rust Single Engine",
    "l25_tag2": "catch_unwind Fail-Safe",
    "l25_tag3": "100% Offline \u00b7 Zero Telemetry",
    "c1_head_16x9": "\u2193 OUTBOUND CUSTOMS \u00b7 crates/vesper-guard",
    "c1_head_3x4": "\u2193 DOWNWARD OUTBOUND CUSTOMS \u00b7 crates/vesper-guard",
    "c1_pill": "&lt;= 2.5 ms \u00b7 G1-G8",
    "c1_bullets": [
      "<b>Deterministic G1-G8 + Stop:</b> <code>&lt;= 2.5 ms</code> native Rust hook (<code>vesper hook &lt;host&gt;</code>) across 5 host protocols",
      "<b>Zero Command Mangling:</b> <code>Allow</code> / <code>Neutral</code> emit <code>0</code> <code>updatedInput</code> mutations; host approvals stay intact",
      "<b>Write, Archive &amp; Ceiling:</b> 13 write utilities, PAX/ZIP Zip-Slip block, NFKC fold &amp; monotonic prompt ceiling"
    ],
    "c2_head_16x9": "\u21c4 VTX SPECULATIVE TX \u00b7 crates/vesper/src/vtx",
    "c2_head_3x4": "\u21c4 VTX SPECULATIVE CAPABILITY TX \u00b7 crates/vesper/src/vtx",
    "c2_pill": "DAR 1.0x \u00b7 vesper tx",
    "c2_quote": "\u201cUndo the agent\u2019s changes. Keep yours.\u201d \u2014 19/19 reverted, 1 human edit preserved",
    "c2_bullets_16x9": [
      "<b>Kernel Cap + Portable Honesty:</b> macOS Seatbelt (<code>0</code> dotfiles; locks <code>.env</code>, <code>.git/hooks</code>, <code>:9233</code> CDP) or <code>portable_tx_gate</code>",
      "<b>CoW Delta &amp; Commit Gate:</b> <code>L0</code> <code>0 B</code> snap; <code>L1</code> APFS <code>clonefile</code> pruned to <code>O(|\u0394|)</code> &amp; <code>exit 70</code> blast-radius breaker",
      "<b>Partial-Undo &amp; Causal Fold:</b> <code>UNDONE_PARTIAL_MVCC</code> + <code>--dry-run</code> + <code>--verify-cmd</code> (<code>exit 76</code>) + 2-tier CAS fault/warn anchors"
    ],
    "c2_bullets_3x4": [
      "<b>Kernel Cap + Portable Honesty:</b> macOS Seatbelt (<code>0</code> dotfiles; locks <code>.env</code>, <code>.git/hooks</code>, <code>:9233</code> CDP) or <code>portable_tx_gate</code>",
      "<b>L0 Zero-Snap &amp; L1 CoW Gate:</b> <code>L0</code> <code>0 B</code> undo disk; <code>L1</code> APFS <code>clonefile</code> pruned to <code>O(|\u0394|)</code> &amp; <code>exit 70</code> mass-delete rollback",
      "<b>MVCC Honesty &amp; Verify Gate:</b> <code>UNDONE_PARTIAL_MVCC</code>, <code>--dry-run</code>, conflict diff, <code>--verify-cmd</code> (<code>exit 76</code>), lineage (<code>exit 75</code>)",
      "<b>Unified CAS Causal Fold:</b> <code>O(1)</code>-memory 2-priority hard-fault + <code>exit 0</code> warning anchors &amp; <code>&lt; 2 ms</code> <code>--verify</code> readback"
    ],
    "c3_head_16x9": "\u2191 RETURN CUSTOMS \u00b7 crates/vesper-ctx",
    "c3_head_3x4": "\u2191 UPWARD RETURN CUSTOMS \u00b7 crates/vesper-ctx",
    "c3_pill": "&lt; 1.0 ms FTS5 \u00b7 CAS",
    "c3_bullets": [
      "<b>Lossless Output Folding:</b> <code>&gt;= 4 KB / 80 lines</code> \u2192 <code>&lt;= 1.4 KB</code> slice + <code>[...elided Lx-Ly...]</code> (4 passthrough locks)",
      "<b>Unified SHA-256 CAS &amp; FTS5:</b> Shared CAS across <code>tx read</code> &amp; <code>page --verify</code>; Porter+Trigram RRF <code>search</code>",
      "<b>3-Strike Retry Breaker:</b> Trips deterministic <code>exit 125</code> on 3rd identical failure when workspace is unchanged"
    ],
    "spine_label": "SHARED SPINE \u00b7 crates/vesper-core",
    "spine_chips": [
      "<b>O_NOFOLLOW</b> 0600 Atomic I/O",
      "Unified CAS <b>blobs/sha256/</b>",
      "MVCC <b>vtx/ledger.json</b> (flock)",
      "SQLite WAL <b>Dual-FTS5</b>",
      "G8 Zero-ACE <b>PolicyIR</b>"
    ],
    "cli_label": "PORCELAIN CLI \u00b7 crates/vesper \u00b7 crates/vesper-hud",
    "cli_chips": [
      "<b>1.</b> activate / deactivate / uninstall",
      "<b>2.</b> doctor",
      "<b>3.</b> tx run|read|undo|status",
      "<b>4.</b> rules (38-Lock)",
      "<b>--help-all:</b> hook\u00b7exec\u00b7page\u00b7search\u00b7rewind\u00b7up\u00b7card\u00b7top"
    ],
    "l3_badge": "LAYER 3 \u00b7 FOUNDATION",
    "l3_title": "Local OS Processes, Filesystem &amp; Model Context Window",
    "l3_pill": "100% Pure Rust \u00b7 Zero Python Runtime \u00b7 cargo --locked",
    "foundations": [
      [
        "macOS Seatbelt &amp; Portable Gate",
        "Ephemeral .sb"
      ],
      [
        "APFS clonefile CoW &amp; Undo Ring",
        "DAR = 1.0x"
      ],
      [
        "Zero-Network Cargo Lock (deny.toml)",
        "0 Net Crates"
      ],
      [
        "Model Context &amp; 5h Quota Budget",
        "Cache-Honest"
      ]
    ],
    "kpis": [
      [
        "emerald",
        "189 / 189",
        "Conformance Vectors \u00b7 0 Python"
      ],
      [
        "dark",
        "&lt;= 2.5 ms",
        "Rust Hook \u00b7 &lt; 2 ms CAS Read"
      ],
      [
        "blue",
        "4 Groups / 6 Cmds",
        "Porcelain CLI + --help-all"
      ],
      [
        "amber",
        "38 Locks \u00b7 0 Net",
        "Mechanical Receipt \u00b7 deny.toml"
      ]
    ]
  },
  "zh-CN": {
    "lang": "zh-CN",
    "top_pill": "\u2b21 VESPEROS v{VER} \u00b7 \u7b2c 2.5 \u5c42\u672c\u5730\u53cc\u5411\u54bd\u5589\u6d77\u5173 \u00b7 APACHE-2.0 / MIT \u5f00\u6e90\u8bb8\u53ef",
    "title": "\u7b2c 2.5 \u5c42\u672c\u5730\u53cc\u5411\u54bd\u5589\u6d77\u5173\u4e0e VTX \u6295\u673a\u80fd\u529b\u4e8b\u52a1\u5f15\u64ce",
    "subtitle": "100% \u7eaf Rust \u5355\u5f15\u64ce\u4e8c\u8fdb\u5236 \u00b7 \u96f6 Python \u8fd0\u884c\u65f6\u4f9d\u8d56 \u00b7 4 \u7ec4\u6781\u7b80 CLI \u00b7 \u201c\u53ea\u64a4\u56de AI \u6539\u574f\u7684\uff0c\u5b8c\u6574\u4fdd\u4f4f\u4f60\u4eb2\u624b\u6539\u7684\u201d",
    "pos_heading": "\u7b2c 2.5 \u5c42\u67b6\u6784\u5b9a\u4f4d (LAYER 2.5)",
    "pos_line1": "<b>\u7b2c 2 \u5c42</b> = \u667a\u80fd\u4f53\u5bbf\u4e3b \u00b7 <b>\u7b2c 3 \u5c42</b> = \u672c\u5730\u7cfb\u7edf\u4e0e\u4e0a\u4e0b\u6587\u7a97\u53e3",
    "pos_line2": "<b>\u7b2c 2.5 \u5c42 (VesperOS)</b> = \u53bb\u7a0b\u5b89\u68c0 + <b>VTX \u6295\u673a\u4e8b\u52a1</b> + \u56de\u7a0b\u5206\u9875",
    "pos_bar_3x4": "<b>\u67b6\u6784\u5b9a\u4f4d\uff1a</b>\u7b2c 2 \u5c42 = \u667a\u80fd\u4f53\u5bbf\u4e3b \u00b7 <b>\u7b2c 2.5 \u5c42 (VesperOS)</b> = \u53bb\u7a0b\u5b89\u68c0 + VTX \u6295\u673a\u4e8b\u52a1 + \u56de\u7a0b\u5206\u9875 \u00b7 \u7b2c 3 \u5c42 = \u672c\u5730\u7cfb\u7edf\u4e0e\u4e0a\u4e0b\u6587",
    "l2_badge": "\u7b2c 2 \u5c42 \u00b7 \u5bbf\u4e3b\u5c42",
    "l2_title": "\u53ef\u63d2\u62d4 AI \u7f16\u7a0b\u667a\u80fd\u4f53\u5bbf\u4e3b",
    "l2_pill_16x9": "\u5b8c\u6574\u4fdd\u7559\u5bbf\u4e3b\u539f\u751f\u5ba1\u6279 \u00b7 \u96f6\u5382\u5546\u7ed1\u5b9a \u00b7 0 MCP Schema \u542f\u52a8\u7a0e",
    "l2_pill_3x4": "\u4fdd\u7559\u5bbf\u4e3b\u539f\u751f\u5ba1\u6279 \u00b7 0 MCP Schema \u542f\u52a8\u7a0e",
    "hosts": [
      [
        "Claude Code",
        "PreToolUse / Stop"
      ],
      [
        "Codex CLI",
        "\u94a9\u5b50 / VTX / Exec"
      ],
      [
        "Cursor",
        "camelCase \u94a9\u5b50"
      ],
      [
        "Antigravity",
        "\u539f\u751f\u94a9\u5b50"
      ],
      [
        "\u4efb\u610f JSON / CLI \u5bbf\u4e3b",
        "--protocol generic"
      ]
    ],
    "flows_16x9": [
      [
        "amber",
        "\u2193 \u53bb\u7a0b\u5de5\u5177\u4e0e Shell \u5b89\u68c0 (G1-G8 + Stop)"
      ],
      [
        "blue",
        "\u21c4 VTX \u5185\u6838\u80fd\u529b\u56f4\u680f + APFS CoW \u64a4\u9500 + 19+1 MVCC \u95e8\u7981"
      ],
      [
        "emerald",
        "\u2191 \u56de\u7a0b\u7edf\u4e00 CAS / \u53cc FTS5 \u6298\u53e0\u4e0e\u68c0\u7d22"
      ]
    ],
    "flows_3x4": [
      [
        "amber",
        "\u2193 \u53bb\u7a0b G1-G8 \u5b89\u68c0\u4e0e VTX \u5185\u6838\u80fd\u529b\u56f4\u680f"
      ],
      [
        "emerald",
        "\u2191 CoW MVCC \u56de\u6eda + &lt;= 1.4 KB / 2.4 KB CAS \u951a\u70b9"
      ]
    ],
    "l25_badge": "\u2b21 \u7b2c 2.5 \u5c42",
    "l25_title_16x9": "VESPEROS \u7eaf RUST \u5355\u5f15\u64ce\u53cc\u5411\u6d77\u5173 &amp; VTX \u4e8b\u52a1\u5f15\u64ce",
    "l25_title_3x4": "VESPEROS \u7eaf RUST \u53cc\u5411\u6d77\u5173 &amp; VTX \u5f15\u64ce",
    "l25_tag1": "v{VER} \u65b0\u589e: 100% \u7eaf Rust \u5355\u5f15\u64ce",
    "l25_tag2": "catch_unwind \u5d29\u6e83\u81ea\u62a4",
    "l25_tag3": "100% \u79bb\u7ebf \u00b7 \u96f6\u9065\u6d4b",
    "c1_head_16x9": "\u2193 \u53bb\u7a0b\u51fa\u5883\u6d77\u5173 \u00b7 crates/vesper-guard",
    "c1_head_3x4": "\u2193 \u53bb\u7a0b\u51fa\u5883\u6d77\u5173 \u00b7 crates/vesper-guard",
    "c1_pill": "&lt;= 2.5 ms \u00b7 G1-G8 \u5b89\u68c0",
    "c1_bullets": [
      "<b>G1-G8 + Stop \u786e\u5b9a\u6027\u5f15\u64ce\uff1a</b><code>&lt;= 2.5 ms</code> \u539f\u751f Rust \u94a9\u5b50\uff08<code>vesper hook &lt;host&gt;</code>\uff09\uff0c\u901a\u914d 5 \u7c7b\u5bbf\u4e3b\u534f\u8bae",
      "<b>\u96f6\u547d\u4ee4\u7be1\u6539\u94c1\u5f8b\uff1a</b><code>Allow</code> / <code>Neutral</code> \u4ea7\u51fa <code>0</code> \u5904 <code>updatedInput</code> \u6539\u5199\uff0c\u5b8c\u6574\u4fdd\u7559\u5bbf\u4e3b\u539f\u751f\u5ba1\u6279\u6d41",
      "<b>\u5f52\u6863\u3001\u8f6f\u94fe\u4e0e\u5b57\u8282\u4e0a\u9650\u9501\uff1a</b>\u62e6\u622a 13 \u4e2a\u5199\u5de5\u5177\u3001PAX/ZIP \u89e3\u538b\u7a7f\u8d8a\u3001NFKC \u6df7\u6dc6\u4e0e\u63d0\u793a\u8bcd\u5355\u8c03\u4e0a\u9650"
    ],
    "c2_head_16x9": "\u21c4 VTX \u6295\u673a\u4e8b\u52a1 \u00b7 crates/vesper/src/vtx",
    "c2_head_3x4": "\u21c4 VTX \u6295\u673a\u80fd\u529b\u4e8b\u52a1\u5f15\u64ce \u00b7 crates/vesper/src/vtx",
    "c2_pill": "DAR 1.0x \u00b7 vesper tx",
    "c2_quote": "\u201c\u53ea\u64a4\u56de AI \u6539\u574f\u7684\uff0c\u5b8c\u6574\u4fdd\u4f4f\u4f60\u4eb2\u624b\u6539\u7684\u201d \u2014 19/19 \u7cbe\u786e\u56de\u6eda\uff0c1 \u4e2a\u624b\u6539\u6587\u4ef6\u96f6\u8986\u76d6",
    "c2_bullets_16x9": [
      "<b>\u5185\u6838\u56f4\u680f + \u8de8\u5e73\u53f0\u8bda\u5b9e\u62ab\u9732\uff1a</b>macOS Seatbelt\uff08<code>0</code> \u9690\u85cf\u6587\u4ef6\uff0c\u9501\u6b7b <code>.env</code>\u3001<code>.git/hooks</code>\u3001<code>:9233</code>\uff09\u6216 <code>portable_tx_gate</code>",
      "<b>CoW \u589e\u91cf\u4e0e\u63d0\u4ea4\u95e8\u7981\uff1a</b><code>L0</code> \u96f6\u9884\u5feb\u7167\uff08<code>0 B</code>\uff09\uff1b<code>L1</code> APFS <code>clonefile</code> \u88c1\u526a\u81f3 <code>O(|\u0394|)</code>\uff0c\u8d85\u9650\u5220\u9664 <code>exit 70</code> \u81ea\u52a8\u56de\u6eda",
      "<b>\u90e8\u5206\u56de\u6eda\u4e0e\u56e0\u679c\u6298\u53e0\uff1a</b><code>UNDONE_PARTIAL_MVCC</code> + <code>--dry-run</code> + <code>--verify-cmd</code>\uff08<code>exit 76</code>\uff09+ \u53cc\u4f18\u5148\u7ea7 CAS \u6545\u969c/\u544a\u8b66\u951a\u70b9"
    ],
    "c2_bullets_3x4": [
      "<b>\u5185\u6838\u56f4\u680f + \u8de8\u5e73\u53f0\u8bda\u5b9e\u62ab\u9732\uff1a</b>macOS Seatbelt\uff08<code>0</code> \u9690\u85cf\u6587\u4ef6\uff0c\u9501\u6b7b <code>.env</code>\u3001<code>.git/hooks</code>\u3001<code>:9233</code>\uff09\u6216 <code>portable_tx_gate</code>",
      "<b>L0 \u96f6\u5feb\u7167\u4e0e L1 CoW \u95e8\u7981\uff1a</b><code>L0</code> \u96f6\u9884\u5feb\u7167\uff08<code>0 B</code>\uff09\uff1b<code>L1</code> APFS <code>clonefile</code> \u88c1\u526a\u81f3 <code>O(|\u0394|)</code>\uff0c\u8d85\u9650\u5220\u9664 <code>exit 70</code> \u81ea\u52a8\u6062\u590d",
      "<b>MVCC \u8bda\u5b9e\u72b6\u6001\u4e0e\u5de5\u7a0b\u95e8\u7981\uff1a</b><code>UNDONE_PARTIAL_MVCC</code>\u3001<code>--dry-run</code>\u3001\u51b2\u7a81 diff \u62ab\u9732\u3001<code>--verify-cmd</code>\uff08<code>exit 76</code>\uff09\u3001\u8840\u7f18\u5931\u6548\uff08<code>exit 75</code>\uff09",
      "<b>\u7edf\u4e00 CAS \u56e0\u679c\u6298\u53e0\uff1a</b><code>O(1)</code> \u5185\u5b58\u53cc\u4f18\u5148\u7ea7\u786c\u6545\u969c + <code>exit 0</code> \u9ad8\u5371\u544a\u8b66\u951a\u70b9\u4e0e <code>&lt; 2 ms</code> <code>--verify</code> \u6821\u9a8c\u56de\u8bfb"
    ],
    "c3_head_16x9": "\u2191 \u56de\u7a0b\u5165\u5883\u6d77\u5173 \u00b7 crates/vesper-ctx",
    "c3_head_3x4": "\u2191 \u56de\u7a0b\u5165\u5883\u6d77\u5173 \u00b7 crates/vesper-ctx",
    "c3_pill": "&lt; 1.0 ms FTS5 \u00b7 CAS",
    "c3_bullets": [
      "<b>\u8fdb\u7a0b\u8fb9\u754c\u65e0\u635f\u6298\u53e0\uff1a</b><code>&gt;= 4 KB / 80 \u884c</code> \u2192 <code>&lt;= 1.4 KB</code> \u6458\u8981 + <code>[...elided Lx-Ly...]</code>\uff084 \u628a\u900f\u4f20\u9501\uff09",
      "<b>\u7edf\u4e00 SHA-256 CAS \u4e0e\u53cc FTS5\uff1a</b><code>tx read</code> \u4e0e <code>page --verify</code> \u5171\u4eab CAS\uff1bPorter+Trigram RRF <code>search</code>",
      "<b>\u4e09\u6b21\u8fde\u8d25\u91cd\u8bd5\u7194\u65ad\uff1a</b>\u5de5\u4f5c\u533a\u6307\u7eb9\u672a\u53d8\u4e14\u8fde\u7eed\u7b2c 3 \u6b21\u540c\u7c7b\u5931\u8d25\u65f6\uff0c\u786e\u5b9a\u6027\u89e6\u53d1 <code>exit 125</code> \u7194\u65ad\u6b62\u635f"
    ],
    "spine_label": "\u5171\u4eab\u5e95\u5ea7 \u00b7 crates/vesper-core",
    "spine_chips": [
      "<b>O_NOFOLLOW</b> 0600 \u539f\u5b50\u8bfb\u5199",
      "\u7edf\u4e00 CAS <b>blobs/sha256/</b>",
      "MVCC <b>vtx/ledger.json</b>",
      "SQLite WAL <b>\u53cc FTS5</b>",
      "G8 \u96f6\u6267\u884c <b>PolicyIR</b>"
    ],
    "cli_label": "4 \u7ec4\u6781\u7b80 CLI \u00b7 crates/vesper \u00b7 crates/vesper-hud",
    "cli_chips": [
      "<b>1.</b> activate / deactivate / uninstall",
      "<b>2.</b> doctor \u81ea\u68c0",
      "<b>3.</b> tx run|read|undo|status",
      "<b>4.</b> rules (38\u9501)",
      "<b>--help-all:</b> hook\u00b7exec\u00b7page\u00b7search\u00b7rewind\u00b7up\u00b7card\u00b7top"
    ],
    "l3_badge": "\u7b2c 3 \u5c42 \u00b7 \u57fa\u7840\u5c42",
    "l3_title": "\u672c\u5730\u64cd\u4f5c\u7cfb\u7edf\u8fdb\u7a0b\u3001\u6587\u4ef6\u7cfb\u7edf\u4e0e\u6a21\u578b\u4e0a\u4e0b\u6587\u7a97\u53e3",
    "l3_pill": "100% \u7eaf Rust \u00b7 \u96f6 Python \u8fd0\u884c\u65f6 \u00b7 cargo --locked",
    "foundations": [
      [
        "macOS Seatbelt \u4e0e\u8de8\u5e73\u53f0\u95e8\u7981",
        "\u4e34\u65f6 .sb \u56f4\u680f"
      ],
      [
        "APFS clonefile CoW \u64a4\u9500\u73af",
        "DAR = 1.0x"
      ],
      [
        "\u96f6\u7f51\u7edc Cargo \u4f9d\u8d56\u9501 (deny.toml)",
        "0 \u8054\u7f51\u4f9d\u8d56"
      ],
      [
        "\u6a21\u578b\u4e0a\u4e0b\u6587\u4e0e 5h \u989d\u5ea6\u9884\u7b97",
        "\u7f13\u5b58\u8bda\u5b9e\u8d26\u672c"
      ]
    ],
    "kpis": [
      [
        "emerald",
        "189 / 189",
        "\u4e25\u683c\u4e00\u81f4\u6027\u5411\u91cf \u00b7 0 Python"
      ],
      [
        "dark",
        "&lt;= 2.5 ms",
        "Rust \u94a9\u5b50 \u00b7 &lt; 2 ms CAS \u56de\u8bfb"
      ],
      [
        "blue",
        "4 \u7ec4 / 6 \u547d\u4ee4",
        "\u6781\u7b80\u4e3b\u547d\u4ee4 + --help-all"
      ],
      [
        "amber",
        "38 \u628a\u9501 \u00b7 0 \u8054\u7f51\u5305",
        "\u673a\u68b0\u7f6e\u6362\u6536\u636e \u00b7 deny.toml"
      ]
    ]
  }
}


def resolve_default_chrome() -> str:
    env_chrome = os.environ.get("VESPER_CHROME_PATH", "").strip()
    if env_chrome and Path(env_chrome).is_file():
        return env_chrome
    for cand in CHROME_CANDIDATES:
        if Path(cand).is_file():
            return cand
    for bin_name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser"):
        found = shutil.which(bin_name)
        if found:
            return found
    return CHROME_CANDIDATES[0]


def _strip_base64_keep_lines(text: str) -> str:
    return BASE64_DATA_URI_RE.sub(
        lambda m: "data:inline-base64-omitted" + ("\n" * m.group(0).count("\n")),
        text,
    )


def load_deny_words(deny_words_file: Optional[Path]) -> List[str]:
    if deny_words_file is None:
        return []
    words: List[str] = []
    for raw in deny_words_file.read_text(encoding="utf-8").splitlines():
        item = raw.strip()
        if not item or item.startswith("#"):
            continue
        words.append(item)
    return words


def run_public_check(html_text: str, deny_words: Sequence[str]) -> List[Dict[str, Any]]:
    cleaned = _strip_base64_keep_lines(html_text)
    lines = cleaned.splitlines()
    stats: Dict[str, Dict[str, Any]] = {}

    def _record(category: str, lineno: int, hits_in_line: int) -> None:
        entry = stats.setdefault(category, {"category": category, "count": 0, "lines": []})
        entry["count"] += hits_in_line
        if lineno not in entry["lines"] and len(entry["lines"]) < 50:
            entry["lines"].append(lineno)

    lowered_deny = [w.lower() for w in deny_words]
    for lineno, line in enumerate(lines, start=1):
        for category, pattern in PUBLIC_CHECK_PATTERNS:
            matches = pattern.findall(line)
            if matches:
                _record(category, lineno, len(matches))
        if lowered_deny:
            line_lower = line.lower()
            line_hits = 0
            for word in lowered_deny:
                if word in line_lower:
                    line_hits += line_lower.count(word)
            if line_hits:
                _record("deny_word", lineno, line_hits)

    return list(stats.values())


def _extract_url_scheme(raw_url: str) -> str:
    if ":" not in raw_url:
        return ""
    head = raw_url.split(":", 1)[0].strip().lower()
    return head if head.replace("+", "").replace("-", "").replace(".", "").isalnum() else ""


def _summarize_blocked_url(url: str) -> str:
    return url.split("#", 1)[0].split("?", 1)[0][:180]


def generate_zoom_crops(png_path: Path, crops_dir: Path) -> List[Dict[str, Any]]:
    from PIL import Image

    crops_dir.mkdir(parents=True, exist_ok=True)
    results: List[Dict[str, Any]] = []
    with Image.open(png_path) as img:
        w, h = img.size
        cw = min(w, max(360, int(round(w * 0.32))))
        ch = min(h, max(240, int(round(h * 0.32))))
        regions = [
            ("top_left", (0, 0, cw, ch)),
            ("top_right", (w - cw, 0, w, ch)),
            ("bottom_left", (0, h - ch, cw, h)),
            ("bottom_right", (w - cw, h - ch, w, h)),
            ("center", ((w - cw) // 2, (h - ch) // 2, (w - cw) // 2 + cw, (h - ch) // 2 + ch)),
        ]
        for name, box in regions:
            crop = img.crop(box)
            zoomed = crop.resize((crop.width * 2, crop.height * 2), Image.Resampling.NEAREST)
            out_path = crops_dir / f"{name}.png"
            zoomed.save(out_path, format="PNG")
            results.append(
                {
                    "name": name,
                    "path": str(out_path),
                    "width": zoomed.width,
                    "height": zoomed.height,
                    "bytes": out_path.stat().st_size,
                }
            )
    return results


def _write_json_out(json_out: Optional[Path], payload: Dict[str, Any]) -> None:
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build_architecture_html(locale: str, aspect: str, version: str) -> str:
    """Build self-contained offline HTML for a VesperOS Layer 2.5 Retina blueprint."""
    c = ARCHITECTURE_COPY[locale]
    is_wide = aspect == "16x9"
    vw, vh = (1600, 900) if is_wide else (1080, 1440)
    top_pill = c["top_pill"].format(VER=version)
    l25_tag1 = c["l25_tag1"].format(VER=version)

    host_items = []
    for h_name, h_hook in c["hosts"]:
        host_items.append(
            f'<div class="host-tile"><span class="host-name">{h_name}</span>'
            f'<span class="host-hook">{h_hook}</span></div>'
        )
    hosts_html = "".join(host_items)

    flows = c["flows_16x9"] if is_wide else c["flows_3x4"]
    flow_html = "".join(
        f'<div class="flow-pill flow-{tone}">{label}</div>' for tone, label in flows
    )

    c1_head = c["c1_head_16x9"] if is_wide else c["c1_head_3x4"]
    c2_head = c["c2_head_16x9"] if is_wide else c["c2_head_3x4"]
    c3_head = c["c3_head_16x9"] if is_wide else c["c3_head_3x4"]
    c2_bullets = c["c2_bullets_16x9"] if is_wide else c["c2_bullets_3x4"]

    def _render_bullets(items: Sequence[str], dot_cls: str) -> str:
        return "".join(
            f'<li><span class="b-dot {dot_cls}"></span><span class="b-txt">{it}</span></li>'
            for it in items
        )

    spine_chips_html = "".join(f'<span class="dark-chip">{ch}</span>' for ch in c["spine_chips"])
    cli_chips_html = "".join(f'<span class="dark-chip">{ch}</span>' for ch in c["cli_chips"])

    found_html = "".join(
        f'<div class="found-tile"><span class="found-name">{fn}</span>'
        f'<span class="found-meta">{fm}</span></div>'
        for fn, fm in c["foundations"]
    )

    kpi_html = "".join(
        f'<div class="kpi-cell"><div class="kpi-val kpi-{tone}">{val}</div>'
        f'<div class="kpi-lbl">{lbl}</div></div>'
        for tone, val, lbl in c["kpis"]
    )

    if is_wide:
        header_html = f"""
        <header class="top-header wide">
          <div class="title-block">
            <div class="version-pill">{top_pill}</div>
            <h1>{c["title"]}</h1>
            <p class="subtitle">{c["subtitle"]}</p>
          </div>
          <div class="pos-callout">
            <div class="pos-heading">{c["pos_heading"]}</div>
            <div class="pos-line">{c["pos_line1"]}</div>
            <div class="pos-line">{c["pos_line2"]}</div>
          </div>
        </header>
        """
        l25_tags_html = (
            f'<div class="l25-tags">'
            f'<span class="l25-tag tag-blue">{l25_tag1}</span>'
            f'<span class="l25-tag tag-slate">{c["l25_tag2"]}</span>'
            f'<span class="l25-tag tag-slate">{c["l25_tag3"]}</span>'
            f"</div>"
        )
    else:
        header_html = f"""
        <header class="top-header tall">
          <div class="title-block">
            <div class="version-pill">{top_pill}</div>
            <h1>{c["title"]}</h1>
            <p class="subtitle">{c["subtitle"]}</p>
          </div>
          <div class="pos-bar-3x4">{c["pos_bar_3x4"]}</div>
        </header>
        """
        l25_tags_html = (
            f'<div class="l25-tags">'
            f'<span class="l25-tag tag-blue">{l25_tag1}</span>'
            f'<span class="l25-tag tag-slate">{c["l25_tag3"]}</span>'
            f"</div>"
        )

    l2_pill = c["l2_pill_16x9"] if is_wide else c["l2_pill_3x4"]
    l25_title = c["l25_title_16x9"] if is_wide else c["l25_title_3x4"]
    layout_cls = "layout-16x9" if is_wide else "layout-3x4"

    return f"""<!DOCTYPE html>
<html lang="{c["lang"]}">
<head>
<meta charset="utf-8">
<title>VesperOS v{version} Layer 2.5 Architecture ({locale} {aspect})</title>
<style>
  * {{
    box-sizing: border-box;
    margin: 0;
    padding: 0;
  }}
  html, body {{
    width: {vw}px;
    height: {vh}px;
    overflow: hidden;
    background-color: #F8FAFC;
    background-image:
      linear-gradient(to right, rgba(203, 213, 225, 0.36) 1px, transparent 1px),
      linear-gradient(to bottom, rgba(203, 213, 225, 0.36) 1px, transparent 1px);
    background-size: 24px 24px;
    color: #0F172A;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Segoe UI", sans-serif;
    -webkit-font-smoothing: antialiased;
  }}
  code, .mono {{
    font-family: "SF Mono", "JetBrains Mono", Menlo, Monaco, Consolas, "PingFang SC", monospace;
  }}
  .canvas {{
    width: 100%;
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }}
  .layout-16x9 .canvas {{
    padding: 20px 34px;
  }}
  .layout-3x4 .canvas {{
    padding: 24px 30px;
  }}

  /* Header */
  .top-header.wide {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 24px;
  }}
  .top-header.tall {{
    display: flex;
    flex-direction: column;
    gap: 10px;
  }}
  .version-pill {{
    display: inline-block;
    padding: 4px 11px;
    border-radius: 999px;
    background: #FFFBEB;
    border: 1px solid #F59E0B;
    color: #B45309;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11.5px;
    font-weight: 700;
    letter-spacing: 0.03em;
    margin-bottom: 6px;
  }}
  h1 {{
    font-size: 27px;
    line-height: 1.18;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: #090D16;
    margin-bottom: 4px;
  }}
  .layout-3x4 h1 {{
    font-size: 26px;
  }}
  .subtitle {{
    font-size: 13.5px;
    color: #475569;
    font-weight: 500;
  }}
  .pos-callout {{
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-left: 4px solid #0F172A;
    border-radius: 10px;
    padding: 9px 14px;
    min-width: 470px;
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
  }}
  .pos-heading {{
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11px;
    font-weight: 700;
    color: #B45309;
    letter-spacing: 0.04em;
    margin-bottom: 3px;
  }}
  .pos-line {{
    font-size: 12.2px;
    line-height: 1.42;
    color: #334155;
  }}
  .pos-bar-3x4 {{
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-left: 4px solid #0F172A;
    border-radius: 8px;
    padding: 8px 13px;
    font-size: 12.4px;
    color: #334155;
  }}

  /* White Layer Cards (Layer 2 & Layer 3) */
  .white-layer {{
    background: rgba(255, 255, 255, 0.96);
    border: 1px solid #CBD5E1;
    border-radius: 13px;
    padding: 11px 16px;
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.03);
  }}
  .layer-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
    gap: 12px;
  }}
  .layer-head-left {{
    display: flex;
    align-items: center;
    gap: 10px;
  }}
  .badge-l2 {{
    padding: 3px 9px;
    border-radius: 6px;
    background: #EFF6FF;
    border: 1px solid #BFDBFE;
    color: #1D4ED8;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11px;
    font-weight: 700;
  }}
  .badge-l3 {{
    padding: 3px 9px;
    border-radius: 6px;
    background: #F1F5F9;
    border: 1px solid #CBD5E1;
    color: #334155;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11px;
    font-weight: 700;
  }}
  .layer-title {{
    font-size: 14.5px;
    font-weight: 750;
    color: #0F172A;
  }}
  .pill-green {{
    padding: 3px 10px;
    border-radius: 999px;
    background: #ECFDF5;
    border: 1px solid #A7F3D0;
    color: #047857;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11px;
    font-weight: 600;
  }}

  .hosts-grid {{
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 10px;
  }}
  .host-tile {{
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 8px;
    padding: 7px 11px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
  }}
  .layout-3x4 .host-tile {{
    flex-direction: column;
    justify-content: center;
    text-align: center;
    padding: 8px 6px;
    gap: 3px;
  }}
  .host-name {{
    font-size: 12.5px;
    font-weight: 700;
    color: #0F172A;
  }}
  .host-hook {{
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11px;
    font-weight: 600;
    color: #2563EB;
  }}

  /* Flow Row */
  .flows-row {{
    display: grid;
    gap: 14px;
  }}
  .layout-16x9 .flows-row {{
    grid-template-columns: repeat(3, 1fr);
  }}
  .layout-3x4 .flows-row {{
    grid-template-columns: repeat(2, 1fr);
  }}
  .flow-pill {{
    text-align: center;
    padding: 5px 12px;
    border-radius: 8px;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11.5px;
    font-weight: 700;
  }}
  .flow-amber {{
    background: #FFFBEB;
    border: 1px solid #FDE68A;
    color: #B45309;
  }}
  .flow-blue {{
    background: #EFF6FF;
    border: 1px solid #BFDBFE;
    color: #1D4ED8;
  }}
  .flow-emerald {{
    background: #ECFDF5;
    border: 1px solid #A7F3D0;
    color: #047857;
  }}

  /* Layer 2.5 Dark Chassis */
  .l25-chassis {{
    background: #0B0F17;
    border: 1.5px solid #1E293B;
    border-radius: 15px;
    padding: 14px 18px;
    color: #F8FAFC;
    box-shadow: 0 8px 20px rgba(15, 23, 42, 0.14);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }}
  .layout-3x4 .l25-chassis {{
    padding: 16px 18px;
    gap: 11px;
  }}
  .l25-head {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
  }}
  .l25-head-left {{
    display: flex;
    align-items: center;
    gap: 10px;
  }}
  .l25-amber-badge {{
    background: #F59E0B;
    color: #090D16;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11.5px;
    font-weight: 800;
    padding: 3px 10px;
    border-radius: 6px;
    letter-spacing: 0.03em;
    white-space: nowrap;
  }}
  .l25-main-title {{
    font-size: 15.5px;
    font-weight: 800;
    letter-spacing: 0.01em;
    color: #FFFFFF;
    white-space: nowrap;
  }}
  .l25-tags {{
    display: flex;
    align-items: center;
    gap: 7px;
  }}
  .l25-tag {{
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 10.8px;
    font-weight: 600;
    padding: 3px 9px;
    border-radius: 6px;
    white-space: nowrap;
  }}
  .tag-blue {{
    background: rgba(37, 99, 235, 0.2);
    border: 1px solid rgba(96, 165, 250, 0.45);
    color: #93C5FD;
  }}
  .tag-slate {{
    background: rgba(30, 41, 59, 0.85);
    border: 1px solid #334155;
    color: #CBD5E1;
  }}

  /* 3 Engine Sub-Cards */
  .engines-grid {{
    display: grid;
    gap: 12px;
  }}
  .layout-16x9 .engines-grid {{
    grid-template-columns: repeat(3, 1fr);
  }}
  .layout-3x4 .engines-grid {{
    grid-template-columns: 1fr;
    gap: 10px;
  }}
  .engine-card {{
    background: #111827;
    border-radius: 11px;
    padding: 11px 13px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }}
  .card-amber {{
    border: 1px solid rgba(245, 158, 11, 0.45);
    border-top: 2.5px solid #F59E0B;
  }}
  .card-blue {{
    border: 1px solid rgba(59, 130, 246, 0.5);
    border-top: 2.5px solid #3B82F6;
  }}
  .card-emerald {{
    border: 1px solid rgba(16, 185, 129, 0.45);
    border-top: 2.5px solid #10B981;
  }}
  .card-top {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
  }}
  .card-heading {{
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 12px;
    font-weight: 700;
  }}
  .head-amber {{ color: #FBBF24; }}
  .head-blue {{ color: #60A5FA; }}
  .head-emerald {{ color: #34D399; }}

  .card-pill {{
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 10.5px;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 5px;
    white-space: nowrap;
  }}
  .cpill-amber {{
    background: rgba(245, 158, 11, 0.16);
    border: 1px solid rgba(245, 158, 11, 0.4);
    color: #FCD34D;
  }}
  .cpill-blue {{
    background: rgba(59, 130, 246, 0.18);
    border: 1px solid rgba(96, 165, 250, 0.42);
    color: #93C5FD;
  }}
  .cpill-emerald {{
    background: rgba(16, 185, 129, 0.16);
    border: 1px solid rgba(52, 211, 153, 0.4);
    color: #6EE7B7;
  }}

  .vtx-quote {{
    background: rgba(30, 58, 138, 0.35);
    border: 1px solid rgba(96, 165, 250, 0.32);
    border-radius: 6px;
    padding: 4px 8px;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11px;
    color: #DBEAFE;
    font-weight: 600;
  }}

  .bullet-list {{
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: 5px;
  }}
  .bullet-list li {{
    display: flex;
    align-items: flex-start;
    gap: 6px;
    font-size: 11.7px;
    line-height: 1.36;
    color: #CBD5E1;
  }}
  .layout-3x4 .bullet-list li {{
    font-size: 12.1px;
    line-height: 1.38;
  }}
  .bullet-list b {{
    color: #F8FAFC;
    font-weight: 700;
  }}
  .bullet-list code {{
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid #334155;
    border-radius: 4px;
    padding: 0 4px;
    font-size: 10.7px;
    color: #E2E8F0;
    white-space: nowrap;
  }}
  .b-dot {{
    width: 5px;
    height: 5px;
    border-radius: 50%;
    margin-top: 6px;
    flex-shrink: 0;
  }}
  .dot-amber {{ background: #F59E0B; }}
  .dot-blue {{ background: #3B82F6; }}
  .dot-emerald {{ background: #10B981; }}

  /* Spine & Porcelain CLI Bars */
  .sub-bar {{
    background: #111827;
    border: 1px solid #1E293B;
    border-radius: 9px;
    padding: 7px 12px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
  }}
  .layout-3x4 .sub-bar {{
    flex-direction: column;
    align-items: stretch;
    gap: 6px;
    padding: 8px 12px;
  }}
  .sub-bar-label {{
    display: flex;
    align-items: center;
    gap: 7px;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 11.4px;
    font-weight: 700;
    color: #E2E8F0;
    white-space: nowrap;
  }}
  .bar-dot-amber {{
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #F59E0B;
  }}
  .bar-dot-emerald {{
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: #10B981;
  }}
  .chips-wrap {{
    display: flex;
    flex-wrap: nowrap;
    gap: 6px;
    justify-content: flex-end;
  }}
  .layout-3x4 .chips-wrap {{
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-start;
    gap: 6px;
  }}
  .dark-chip {{
    background: #0B0F17;
    border: 1px solid #334155;
    border-radius: 6px;
    padding: 3px 8px;
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 10.5px;
    color: #CBD5E1;
    text-align: center;
    white-space: nowrap;
  }}
  .layout-3x4 .dark-chip {{
    flex: 1 1 auto;
    font-size: 10.5px;
    padding: 4px 8px;
  }}
  .dark-chip b {{
    color: #FFFFFF;
  }}

  /* Layer 3 Foundations */
  .found-grid {{
    display: grid;
    gap: 10px;
  }}
  .layout-16x9 .found-grid {{
    grid-template-columns: repeat(4, 1fr);
  }}
  .layout-3x4 .found-grid {{
    grid-template-columns: repeat(2, 1fr);
    gap: 8px;
  }}
  .found-tile {{
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 8px;
    padding: 7px 11px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
  }}
  .found-name {{
    font-size: 12.2px;
    font-weight: 700;
    color: #0F172A;
  }}
  .found-meta {{
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 10.8px;
    color: #64748B;
    font-weight: 600;
    white-space: nowrap;
  }}

  /* Bottom KPI Bar */
  .kpi-bar {{
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 12px;
    padding: 9px 18px;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.03);
  }}
  .kpi-cell {{
    display: flex;
    align-items: baseline;
    justify-content: center;
    gap: 8px;
    padding: 0 10px;
    border-right: 1px solid #E2E8F0;
  }}
  .kpi-cell:last-child {{
    border-right: none;
  }}
  .layout-3x4 .kpi-cell {{
    flex-direction: column;
    align-items: center;
    gap: 2px;
    text-align: center;
  }}
  .kpi-val {{
    font-family: "SF Mono", Menlo, Consolas, "PingFang SC", monospace;
    font-size: 18px;
    font-weight: 800;
    white-space: nowrap;
  }}
  .layout-3x4 .kpi-val {{
    font-size: 17px;
  }}
  .kpi-emerald {{ color: #059669; }}
  .kpi-dark {{ color: #0F172A; }}
  .kpi-blue {{ color: #1D4ED8; }}
  .kpi-amber {{ color: #D97706; }}
  .kpi-lbl {{
    font-size: 11.8px;
    color: #475569;
    font-weight: 600;
    white-space: nowrap;
  }}
</style>
</head>
<body class="{layout_cls}">
  <div class="canvas">
    {header_html}

    <section class="white-layer">
      <div class="layer-head">
        <div class="layer-head-left">
          <span class="badge-l2">{c["l2_badge"]}</span>
          <span class="layer-title">{c["l2_title"]}</span>
        </div>
        <span class="pill-green">{l2_pill}</span>
      </div>
      <div class="hosts-grid">{hosts_html}</div>
    </section>

    <div class="flows-row">{flow_html}</div>

    <section class="l25-chassis">
      <div class="l25-head">
        <div class="l25-head-left">
          <span class="l25-amber-badge">{c["l25_badge"]}</span>
          <span class="l25-main-title">{l25_title}</span>
        </div>
        {l25_tags_html}
      </div>

      <div class="engines-grid">
        <div class="engine-card card-amber">
          <div class="card-top">
            <span class="card-heading head-amber">{c1_head}</span>
            <span class="card-pill cpill-amber">{c["c1_pill"]}</span>
          </div>
          <ul class="bullet-list">{_render_bullets(c["c1_bullets"], "dot-amber")}</ul>
        </div>

        <div class="engine-card card-blue">
          <div class="card-top">
            <span class="card-heading head-blue">{c2_head}</span>
            <span class="card-pill cpill-blue">{c["c2_pill"]}</span>
          </div>
          <div class="vtx-quote">{c["c2_quote"]}</div>
          <ul class="bullet-list">{_render_bullets(c2_bullets, "dot-blue")}</ul>
        </div>

        <div class="engine-card card-emerald">
          <div class="card-top">
            <span class="card-heading head-emerald">{c3_head}</span>
            <span class="card-pill cpill-emerald">{c["c3_pill"]}</span>
          </div>
          <ul class="bullet-list">{_render_bullets(c["c3_bullets"], "dot-emerald")}</ul>
        </div>
      </div>

      <div class="sub-bar">
        <div class="sub-bar-label"><span class="bar-dot-amber"></span><span>{c["spine_label"]}</span></div>
        <div class="chips-wrap">{spine_chips_html}</div>
      </div>

      <div class="sub-bar">
        <div class="sub-bar-label"><span class="bar-dot-emerald"></span><span>{c["cli_label"]}</span></div>
        <div class="chips-wrap">{cli_chips_html}</div>
      </div>
    </section>

    <section class="white-layer">
      <div class="layer-head">
        <div class="layer-head-left">
          <span class="badge-l3">{c["l3_badge"]}</span>
          <span class="layer-title">{c["l3_title"]}</span>
        </div>
        <span class="pill-green">{c["l3_pill"]}</span>
      </div>
      <div class="found-grid">{found_html}</div>
    </section>

    <footer class="kpi-bar">{kpi_html}</footer>
  </div>
</body>
</html>
"""


def render_single_html_with_browser(
    browser: Any,
    *,
    input_path: Path,
    output_path: Path,
    width: int,
    height: int,
    scale: float,
    strict: bool,
    public_check: bool,
    deny_words: Sequence[str],
    zoom_crops_dir: Optional[Path],
) -> Tuple[int, Dict[str, Any]]:
    from PIL import Image

    if not input_path.is_file():
        return 2, {
            "ok": False,
            "error": "input_not_found",
            "width": 0,
            "height": 0,
            "bytes": 0,
            "console_errors": [],
            "page_errors": [],
            "overflow_x": False,
            "overflow_y": False,
            "overflow_elements": [],
            "blocked_external_requests": [],
            "public_check_hits": [],
            "zoom_crops": [],
        }

    public_check_hits: List[Dict[str, Any]] = []
    if public_check or deny_words:
        html_text = input_path.read_text(encoding="utf-8", errors="ignore")
        public_check_hits = run_public_check(html_text, deny_words)
        if public_check_hits:
            return 1, {
                "ok": False,
                "width": 0,
                "height": 0,
                "bytes": 0,
                "console_errors": [],
                "page_errors": [],
                "overflow_x": False,
                "overflow_y": False,
                "overflow_elements": [],
                "blocked_external_requests": [],
                "public_check_hits": public_check_hits,
                "zoom_crops": [],
            }

    console_errors: List[str] = []
    page_errors: List[str] = []
    blocked_external_requests: List[str] = []

    context = browser.new_context(
        viewport={"width": width, "height": height},
        device_scale_factor=scale,
        service_workers="block",
    )
    try:
        def _route_handler(route: Any) -> None:
            req_url = route.request.url
            scheme = _extract_url_scheme(req_url)
            if scheme in ALLOWED_SCHEMES:
                route.continue_()
            else:
                blocked_external_requests.append(_summarize_blocked_url(req_url))
                route.abort("blockedbyclient")

        context.route("**/*", _route_handler)
        page = context.new_page()

        def _on_console(msg: Any) -> None:
            if msg.type == "error":
                txt = msg.text
                if "ERR_BLOCKED_BY_CLIENT" in txt:
                    return
                console_errors.append(txt[:300])

        def _on_pageerror(err: Any) -> None:
            page_errors.append(str(err)[:300])

        page.on("console", _on_console)
        page.on("pageerror", _on_pageerror)

        page.goto(input_path.as_uri(), wait_until="load", timeout=30000)
        page.evaluate(
            "() => Promise.resolve(document.fonts && document.fonts.ready)"
            ".then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r))))"
        )
        audit = page.evaluate(OVERFLOW_AUDIT_JS)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(output_path), full_page=False, animations="disabled")
    finally:
        context.close()

    with Image.open(output_path) as out_img:
        out_w, out_h = out_img.size
    out_bytes = output_path.stat().st_size
    sha256_hex = hashlib.sha256(output_path.read_bytes()).hexdigest()

    zoom_crops: List[Dict[str, Any]] = []
    if zoom_crops_dir is not None:
        zoom_crops = generate_zoom_crops(output_path, zoom_crops_dir)

    overflow_x = bool(audit["overflow_x"])
    overflow_y = bool(audit["overflow_y"])
    overflow_elements = list(audit["overflow_elements"])

    has_issue = bool(
        console_errors
        or page_errors
        or overflow_x
        or overflow_y
        or overflow_elements
        or blocked_external_requests
        or public_check_hits
    )
    ok = (not has_issue) if strict else True
    payload = {
        "ok": ok,
        "output": str(output_path),
        "sha256": sha256_hex,
        "width": out_w,
        "height": out_h,
        "bytes": out_bytes,
        "audit": audit,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "overflow_x": overflow_x,
        "overflow_y": overflow_y,
        "overflow_elements": overflow_elements,
        "blocked_external_requests": blocked_external_requests,
        "public_check_hits": public_check_hits,
        "zoom_crops": zoom_crops,
    }
    return (0 if ok else 1), payload


def render_architecture_suite(args: argparse.Namespace) -> int:
    from playwright.sync_api import sync_playwright

    chrome_path = Path(args.chrome_path)
    if not chrome_path.is_file():
        payload = {"ok": False, "error": "chrome_not_found", "chrome_path": str(chrome_path)}
        _write_json_out(args.json_out, payload)
        print(json.dumps(payload))
        return 2

    docs_dir = (args.docs_dir or (REPO_ROOT / "docs")).expanduser().resolve()
    html_dir = (args.html_dir or (Path("/tmp") / "vesper-diagram-html")).expanduser().resolve()
    html_dir.mkdir(parents=True, exist_ok=True)
    docs_dir.mkdir(parents=True, exist_ok=True)

    deny_words: List[str] = []
    if args.deny_words_file is not None:
        df = args.deny_words_file.expanduser().resolve()
        if not df.is_file():
            payload = {"ok": False, "error": "deny_words_file_not_found"}
            _write_json_out(args.json_out, payload)
            print(json.dumps(payload))
            return 2
        deny_words = load_deny_words(df)

    specs = [
        ("architecture-16x9", "docs/architecture-16x9.png", "en", "16x9", "architecture-16x9"),
        ("architecture-3x4", "docs/architecture-3x4.png", "en", "3x4", "architecture-3x4"),
        ("architecture-16x9.zh-CN", "docs/architecture-16x9.zh-CN.png", "zh-CN", "16x9", "architecture-16x9"),
        ("architecture-3x4.zh-CN", "docs/architecture-3x4.zh-CN.png", "zh-CN", "3x4", "architecture-3x4"),
    ]

    manifest_diagrams: Dict[str, Dict[str, Any]] = {}
    reports: Dict[str, Any] = {}
    overall_ok = True

    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=str(chrome_path),
            headless=True,
            args=["--disable-gpu-sandbox", "--no-first-run", "--disable-extensions"],
        )
        try:
            for stem, rel_key, locale, aspect, preset_name in specs:
                html_path = html_dir / f"{stem}.html"
                html_content = build_architecture_html(locale=locale, aspect=aspect, version=args.version)
                html_path.write_text(html_content, encoding="utf-8")

                out_png = docs_dir / Path(rel_key).name
                preset = PRESETS[preset_name]
                crops_sub = (
                    args.zoom_crops.expanduser().resolve() / stem
                    if args.zoom_crops is not None
                    else None
                )
                rc, rep = render_single_html_with_browser(
                    browser,
                    input_path=html_path,
                    output_path=out_png,
                    width=int(preset["width"]),
                    height=int(preset["height"]),
                    scale=float(preset["scale"]),
                    strict=bool(args.strict),
                    public_check=bool(args.public_check),
                    deny_words=deny_words,
                    zoom_crops_dir=crops_sub,
                )
                reports[rel_key] = rep
                if rc != 0 or not rep.get("ok"):
                    overall_ok = False
                else:
                    manifest_diagrams[rel_key] = {
                        "sha256": rep["sha256"],
                        "width": rep["width"],
                        "height": rep["height"],
                        "locale": locale,
                    }
        finally:
            browser.close()

    manifest_path = docs_dir / "diagram_manifest.json"
    if overall_ok and not args.no_manifest:
        manifest_doc = {
            "version": args.version,
            "positioning": POSITIONING_LABEL,
            "diagrams": manifest_diagrams,
        }
        manifest_path.write_text(
            json.dumps(manifest_doc, ensure_ascii=True, indent=2) + "\n",
            encoding="ascii",
        )

    summary = {
        "ok": overall_ok,
        "version": args.version,
        "manifest": str(manifest_path),
        "diagrams": reports,
    }
    _write_json_out(args.json_out, summary)
    print(json.dumps(summary, ensure_ascii=True, indent=2))
    return 0 if overall_ok else 1


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Offline Retina HTML-to-PNG visual gate and VesperOS Layer 2.5 architecture diagram renderer."
    )
    parser.add_argument("--input", type=Path, default=None, help="Input local HTML file path.")
    parser.add_argument("--output", type=Path, default=None, help="Output PNG file path.")
    parser.add_argument(
        "--render-architecture",
        action="store_true",
        help="Render all 4 localized VesperOS Layer 2.5 Retina architecture PNGs and update diagram_manifest.json.",
    )
    parser.add_argument("--docs-dir", type=Path, default=None, help="Target docs directory for --render-architecture.")
    parser.add_argument("--html-dir", type=Path, default=None, help="Scratch directory for generated HTML templates.")
    parser.add_argument("--version", default=DEFAULT_VERSION, help="Version label for --render-architecture.")
    parser.add_argument("--no-manifest", action="store_true", help="Skip updating diagram_manifest.json.")
    parser.add_argument(
        "--preset",
        choices=sorted(PRESETS.keys()),
        default="desktop-16x10",
        help="Viewport and scale preset (default: desktop-16x10).",
    )
    parser.add_argument("--width", type=int, default=None, help="Override CSS viewport width in pixels.")
    parser.add_argument("--height", type=int, default=None, help="Override CSS viewport height in pixels.")
    parser.add_argument("--scale", type=float, default=None, help="Override device_scale_factor.")
    parser.add_argument("--strict", dest="strict", action="store_true", default=True, help="Enable strict pixel/overflow gate (default).")
    parser.add_argument("--no-strict", dest="strict", action="store_false", help="Disable strict overflow failure.")
    parser.add_argument("--json-out", type=Path, default=None, help="Write full JSON audit report to this path.")
    parser.add_argument("--zoom-crops", type=Path, default=None, help="Directory for 200%% nearest-neighbor inspection crops.")
    parser.add_argument("--public-check", action="store_true", help="Enable public path/email/secret HTML gate.")
    parser.add_argument("--deny-words-file", type=Path, default=None, help="Optional newline-delimited sensitive term blocklist.")
    parser.add_argument("--chrome-path", default=resolve_default_chrome(), help="Local Google Chrome or Chromium binary path.")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    if args.render_architecture:
        return render_architecture_suite(args)

    if args.input is None or args.output is None:
        print("error: provide --input and --output, or pass --render-architecture", file=sys.stderr)
        return 2

    from playwright.sync_api import sync_playwright

    input_path = args.input.expanduser().resolve()
    output_path = args.output.expanduser().resolve()
    preset = PRESETS[args.preset]
    width = int(preset["width"] if args.width is None else args.width)
    height = int(preset["height"] if args.height is None else args.height)
    scale = float(preset["scale"] if args.scale is None else args.scale)
    if width <= 0 or height <= 0 or scale <= 0:
        payload: Dict[str, Any] = {"ok": False, "error": "invalid_dimensions"}
        _write_json_out(args.json_out, payload)
        print(json.dumps(payload))
        return 2

    deny_words: List[str] = []
    if args.deny_words_file is not None:
        df = args.deny_words_file.expanduser().resolve()
        if not df.is_file():
            payload = {"ok": False, "error": "deny_words_file_not_found"}
            _write_json_out(args.json_out, payload)
            print(json.dumps(payload))
            return 2
        deny_words = load_deny_words(df)

    chrome_path = Path(args.chrome_path)
    if not chrome_path.is_file():
        payload = {"ok": False, "error": "chrome_not_found"}
        _write_json_out(args.json_out, payload)
        print(json.dumps(payload))
        return 2

    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=str(chrome_path),
            headless=True,
            args=["--disable-gpu-sandbox", "--no-first-run", "--disable-extensions"],
        )
        try:
            crops_dir = args.zoom_crops.expanduser().resolve() if args.zoom_crops is not None else None
            rc, payload = render_single_html_with_browser(
                browser,
                input_path=input_path,
                output_path=output_path,
                width=width,
                height=height,
                scale=scale,
                strict=bool(args.strict),
                public_check=bool(args.public_check or args.deny_words_file is not None),
                deny_words=deny_words,
                zoom_crops_dir=crops_dir,
            )
        finally:
            browser.close()

    _write_json_out(args.json_out, payload)
    print(json.dumps(payload, ensure_ascii=True))
    return rc


if __name__ == "__main__":
    sys.exit(main())
