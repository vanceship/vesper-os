#!/usr/bin/env python3
"""Pure-ASCII multilingual rule lexicon for deterministic prompt-to-code scanning (`05_engines/_rule_lexicon.py`).

All CJK lexical entries are encoded strictly via ASCII `\\uXXXX` escape sequences so this
file remains 100% pure ASCII and passes the repository English-only CI gate with zero CJK
characters in source bytes.
"""

from __future__ import annotations

import re
from typing import Dict, List

# Sentence boundary punctuation: English `. ; ! ?` and CJK full-stop / semicolon / exclamation / question.
CJK_SENTENCE_SEPS = "\u3002\uff1b\uff01\uff1f"
LIST_BULLET_PREFIX_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
BACKTICK_RE = re.compile(r"`([^`]+)`")

# English mandatory and prohibition modal cues.
EN_PROHIBITION_RE = re.compile(
    r"(?i)\b(?:forbid|forbidden|never|do\s+not|don't|must\s+not|shall\s+not|ban|banned|"
    r"block|blocked|prohibit|prohibited|disallow|disallowed|avoid\s+running|no\s+bare)\b"
)
EN_MANDATORY_RE = re.compile(
    r"(?i)\b(?:must|never|forbid|forbidden|prohibit|prohibited|disallow|disallowed|"
    r"shall\s+not|must\s+not|do\s+not|don't|always|only|at\s+most|at\s+least|"
    r"max(?:imum)?|min(?:imum)?|under|limit|ceiling|budget|cap|require[sd]?|no\s+bare)\b"
)

# Chinese prohibition cues (encoded strictly as pure-ASCII \uXXXX escapes):
# forbid, strictly forbid, must not, not allowed, cannot, do not, never, ban read/write/delete/use.
ZH_PROHIBITION_RE = re.compile(
    "(?:"
    "\u7981\u6b62"        # forbid
    "|\u4e25\u7981"       # strictly forbid
    "|\u4e0d\u5f97"       # must not
    "|\u4e0d\u8bb8"       # not permitted
    "|\u4e0d\u53ef"       # cannot / must not
    "|\u4e0d\u80fd"       # cannot
    "|\u4e0d\u8981"       # do not
    "|\u5207\u52ff"       # never / do not
    "|\u7edd\u4e0d"       # never
    "|\u7edd\u5bf9\u4e0d" # absolutely not
    "|\u7981[\u8bfb\u5199\u5220\u7528\u63a8\u53d1\u8bb0]" # ban read/write/delete/use/push/send/log
    ")"
)

# Chinese mandatory / quantitative modal cues (pure-ASCII \uXXXX escapes):
# includes all prohibition cues plus must, be sure to, enforce, always, only, at most, no more than, ceiling, at least.
ZH_MANDATORY_RE = re.compile(
    "(?:"
    "\u7981\u6b62"        # forbid
    "|\u4e25\u7981"       # strictly forbid
    "|\u4e0d\u5f97"       # must not
    "|\u4e0d\u8bb8"       # not permitted
    "|\u4e0d\u53ef"       # cannot / must not
    "|\u4e0d\u80fd"       # cannot
    "|\u4e0d\u8981"       # do not
    "|\u5207\u52ff"       # never
    "|\u7edd\u4e0d"       # never
    "|\u7edd\u5bf9\u4e0d" # absolutely not
    "|\u7981[\u8bfb\u5199\u5220\u7528\u63a8\u53d1\u8bb0]"
    "|\u5fc5\u987b"       # must
    "|\u52a1\u5fc5"       # must / be sure to
    "|\u5f3a\u5236"       # enforce / mandatory
    "|\u4e00\u5f8b"       # uniformly / always
    "|\u59cb\u7ec8"       # always
    "|\u4ec5\u9650"       # limited to / only
    "|\u53ea\u80fd"       # can only
    "|\u4ec5\u5141\u8bb8" # only allow
    "|\u53ea\u5141\u8bb8" # only allow
    "|\u6700\u591a"       # at most
    "|\u4e0d\u8d85\u8fc7" # no more than
    "|\u4e0a\u9650"       # ceiling / cap
    "|\u81f3\u5c11"       # at least
    "|\u4e0d\u5c11\u4e8e" # no less than
    ")"
)

# English subjective / judgment protection cues.
EN_SUBJECTIVE_RE = re.compile(
    r"(?i)\b(?:tone|concise|conciseness|plain\s+language|style|taste|visual\s+taste|editorial|"
    r"strategy|strategic|anti-sycophancy|sycophancy|business\s+judgment|human\s+judgment|"
    r"architectural\s+judgment|friendly|polite|empathy|clear\s+and\s+direct|keep\s+summaries\s+short|"
    r"voice|persona|readability|storytelling|persuasive|thoughtful|nuance|"
    r"prefer|consider|appropriate|reasonable|flexible)\b"
)

# Chinese subjective / judgment protection cues (pure-ASCII \uXXXX escapes):
# plain language, concise, brief, elegant, tone, style, voice, anti-sycophancy,
# try to, prefer, appropriate, reasonable, suggest, flexible, at discretion, clear, intuitive, easy to read.
ZH_SUBJECTIVE_RE = re.compile(
    "(?:"
    "\u5927\u767d\u8bdd"  # plain language
    "|\u7b80\u6d01"       # concise
    "|\u7b80\u660e"       # brief
    "|\u4f18\u96c5"       # elegant
    "|\u8bed\u6c14"       # tone
    "|\u98ce\u683c"       # style
    "|\u53e3\u543b"       # tone of voice
    "|\u6587\u98ce"       # writing style
    "|\u9632\u987a\u4ece" # anti-sycophancy
    "|\u53cd\u987a\u4ece" # anti-sycophancy
    "|\u5c3d\u91cf"       # try to
    "|\u4f18\u5148"       # prefer
    "|\u9002\u5f53"       # appropriate
    "|\u5408\u7406"       # reasonable
    "|\u5efa\u8bae"       # suggest
    "|\u7075\u6d3b"       # flexible
    "|\u914c\u60c5"       # at discretion
    "|\u6e05\u6670"       # clear
    "|\u76f4\u89c2"       # intuitive
    "|\u6613\u61c2"       # easy to understand
    "|\u5ba1\u7f8e"       # aesthetic taste
    ")"
)

# Hard machine-checkable anchors (stage-2 gate).
BYTE_THRESHOLD_RE = re.compile(
    r"(?i)(?:<=?|under|max(?:imum)?|at\s+most|ceiling|limit|budget|cap"
    r"|\u4e0d\u8d85\u8fc7|\u6700\u591a|\u4e0a\u9650|\u9650\u5236)[^\n]{0,24}?"
    r"(\d+(?:,\d{3})*)\s*(bytes?|b\b|kb|kib|mb|mib|\u5b57\u8282)"
    r"|(\d+(?:,\d{3})*)\s*(bytes?|kb|kib|mb|mib|\u5b57\u8282)\s*"
    r"(?:limit|ceiling|max(?:imum)?|budget|cap|\u4ee5\u5185|\u4e0a\u9650)"
)
NUMERIC_UNIT_ANCHOR_RE = re.compile(
    r"(?i)\b\d+(?:,\d{3})*\s*(?:bytes?|kb|kib|mb|mib|ms|s|sec|seconds?|lines?|files?|%|\u5b57\u8282|\u884c|\u6761|\u79d2)\b"
)
PATH_OR_EXT_ANCHOR_RE = re.compile(
    r"(?:\.env(?:\.[A-Za-z0-9_.-]+)?|\.ssh\b|id_(?:rsa|ed25519)\b"
    r"|[A-Za-z0-9_.-]+/[A-Za-z0-9_.*-]*"
    r"|\*\.[A-Za-z0-9]+"
    r"|\b[A-Za-z0-9_.-]+\.(?:md|json|py|toml|ya?ml|txt|sh|key|pem|env|log|sqlite|db)\b"
    r"|\b(?:LICENSE|README\.md|CHANGELOG\.md|AGENTS\.md|CLAUDE\.md|SOUL\.md)\b)"
)
CLI_FLAG_ANCHOR_RE = re.compile(r"(?:^|\s)--?[A-Za-z][A-Za-z0-9_-]*(?=\s|$|[`'\",.;:\u3002\uff1b])")
ENV_VAR_ANCHOR_RE = re.compile(r"\b[A-Z][A-Z0-9]{1,}_[A-Z0-9_]+\b")
JSON_KEY_SIGNAL_RE = re.compile(
    r"(?i)(?:\b(?:json|schema|manifest|config)\b[^\n]{0,60}(?:\b(?:key|keys|field|fields|property|properties)\b|\u5b57\u6bb5|\u952e)"
    r"|\b(?:require|must\s+(?:have|contain|include))\b[^\n]{0,40}\bjson\s+(?:key|keys|field|fields)\b)"
)
REQ_FILE_SIGNAL_RE = re.compile(
    r"(?i)(?:\b(?:must\s+exist|require[sd]?\s+file|always\s+include\s+file|keep\s+[^\n]{0,30}\s+present|file\s+must\s+be\s+present)\b"
    r"|(?:\u5fc5\u987b\u5b58\u5728|\u5fc5\u987b\u5305\u542b\u6587\u4ef6|\u4e0d\u53ef\u7f3a\u5931))"
)
REGEX_IN_FILE_SIGNAL_RE = re.compile(
    r"(?i)(?:\b(?:must\s+not\s+contain|never\s+(?:contain|include|write|commit)|"
    r"forbid[^\n]{0,30}\b(?:marker|token|regex|pattern|string|secret|cjk|todo)|no\s+(?:bare\s+)?todo|"
    r"ban\s+[^\n]{0,30}\b(?:pattern|regex|string))\b"
    r"|(?:(?:\u4e0d\u5f97|\u7981\u6b62|\u4e25\u7981)[^\n]{0,12}(?:\u5305\u542b|\u51fa\u73b0|\u5b58\u5728|\u63d0\u4ea4)))"
)
CMD_SIGNAL_RE = re.compile(
    r"(?i)(?:\b(?:rm\s+-rf|rm\s+-[A-Za-z]*r|git\s+push|git\s+reset\s+--hard|"
    r"curl\s+[^\n]*\|\s*(?:sh|bash)|wget\s+[^\n]*\|\s*(?:sh|bash)|"
    r"sudo\b|chmod\s+-R|mkfs\b|dd\s+if=|shell\s+command|command\s+pattern|cli\s+flag)\b"
    r"|(?:\u8fd0\u884c|\u6267\u884c|\u8c03\u7528)[^\n]{0,8}`[^`]+`)"
)
WRITE_SCOPE_SIGNAL_RE = re.compile(
    r"(?i)(?:\b(?:must\s+be\s+written\s+to|write\s+only\s+to|written\s+to\s+`[^`]+`\s+only)\b"
    r"|(?:\u5fc5\u987b\u5199\u5165|\u4ec5\u5141\u8bb8\u5199\u5165|\u53ea\u80fd\u5199\u5165|\u5fc5\u987b\u8f93\u51fa\u5230))"
)


def split_clauses(text: str) -> List[str]:
    """Split English and Chinese prose into clauses while preserving backtick spans."""
    if not text or not text.strip():
        return []
    clauses: List[str] = []
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").splitlines():
        line = LIST_BULLET_PREFIX_RE.sub("", raw_line).strip()
        if not line:
            continue
        buf: List[str] = []
        in_bt = False
        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch == "`":
                in_bt = not in_bt
                buf.append(ch)
                i += 1
                continue
            if not in_bt:
                if ch in CJK_SENTENCE_SEPS or ch == ";":
                    buf.append(ch)
                    seg = "".join(buf).strip()
                    if seg:
                        clauses.append(seg)
                    buf = []
                    i += 1
                    continue
                if ch in ".!?" and (i + 1 == n or line[i + 1].isspace()):
                    # Avoid splitting on version numbers or dotted filenames like `1.0` / `README.md`.
                    prev = line[i - 1] if i > 0 else ""
                    nxt = line[i + 1] if i + 1 < n else ""
                    if ch == "." and prev.isdigit() and nxt.isdigit():
                        buf.append(ch)
                        i += 1
                        continue
                    buf.append(ch)
                    seg = "".join(buf).strip()
                    if seg:
                        clauses.append(seg)
                    buf = []
                    i += 1
                    continue
            buf.append(ch)
            i += 1
        rem = "".join(buf).strip()
        if rem:
            clauses.append(rem)
    return clauses


def has_prohibition_cue(text: str) -> bool:
    return bool(EN_PROHIBITION_RE.search(text) or ZH_PROHIBITION_RE.search(text))


def has_mandatory_cue(text: str) -> bool:
    return bool(EN_MANDATORY_RE.search(text) or ZH_MANDATORY_RE.search(text))


def has_subjective_cue(text: str) -> bool:
    return bool(EN_SUBJECTIVE_RE.search(text) or ZH_SUBJECTIVE_RE.search(text))


def extract_hard_anchors(text: str) -> Dict[str, List[str]]:
    """Extract machine-checkable anchors (backticks, paths, numeric thresholds, CLI flags, env vars)."""
    backticks = [bt.strip() for bt in BACKTICK_RE.findall(text) if bt.strip()]
    paths = [m.group(0) for m in PATH_OR_EXT_ANCHOR_RE.finditer(text)]
    numeric_units = [m.group(0).strip() for m in NUMERIC_UNIT_ANCHOR_RE.finditer(text)]
    cli_flags = [m.group(0).strip() for m in CLI_FLAG_ANCHOR_RE.finditer(text)]
    env_vars = [m.group(0).strip() for m in ENV_VAR_ANCHOR_RE.finditer(text)]
    return {
        "backticks": backticks,
        "paths": paths,
        "numeric_units": numeric_units,
        "cli_flags": cli_flags,
        "env_vars": env_vars,
    }


def has_hard_anchor(anchors: Dict[str, List[str]]) -> bool:
    return any(bool(v) for v in anchors.values())
