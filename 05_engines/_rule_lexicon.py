#!/usr/bin/env python3
"""Pure-ASCII multilingual rule lexicon for deterministic prompt-to-code scanning (`05_engines/_rule_lexicon.py`).

All CJK lexical entries are encoded strictly via ASCII `\\uXXXX` escape sequences so this
file remains 100% pure ASCII (0 non-ASCII bytes) and passes the repository English-only
CI gate with zero CJK characters in source bytes.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

# Sentence boundary punctuation: English `. ; ! ?` and CJK full-stop / semicolon / exclamation / question.
CJK_SENTENCE_SEPS = "\u3002\uff1b\uff01\uff1f"
# Sub-clause boundary splitters for Chinese triple-gate evaluation (full-stop, semicolon, comma, newline).
ZH_SUBCLAUSE_SPLIT_RE = re.compile(r"[\u3002\uff1b\uff0c;\n]+")
CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")

LIST_BULLET_PREFIX_RE = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")
INLINE_LITERAL_RE = re.compile(
    r"\x60(?P<code>[^\x60]+)\x60"
    r'|"(?P<double>(?:\\.|[^"\\])*)"'
    r"|(?<!\w)'(?P<single>(?:\\.|[^'\\])*)'(?!\w)"
    r"|\u201c(?P<curly_double>[^\u201d]+)\u201d"
    r"|\u2018(?P<curly_single>[^\u2019]+)\u2019"
)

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
# forbid (7981 6b62), strictly forbid (4e25 7981), must not (4e0d 5f97),
# not allowed (4e0d 5141 8bb8), not permitted (4e0d 51c6 / 4e0d 8bb8),
# please do not (8bf7 52ff), never (5207 52ff), cannot (4e0d 53ef / 4e0d 80fd),
# do not (4e0d 8981), never (7edd 4e0d / 7edd 5bf9 4e0d), ban-verb.
ZH_PROHIBITION_RE = re.compile(
    "(?:"
    "\u7981\u6b62"        # forbid
    "|\u4e25\u7981"       # strictly forbid
    "|\u4e0d\u5f97"       # must not
    "|\u4e0d\u5141\u8bb8" # not allowed
    "|\u4e0d\u51c6"       # not permitted
    "|\u8bf7\u52ff"       # please do not
    "|\u5207\u52ff"       # never / do not
    "|\u4e0d\u53ef"       # cannot / must not
    "|\u4e0d\u8bb8"       # not permitted (short)
    "|\u4e0d\u80fd"       # cannot
    "|\u4e0d\u8981"       # do not
    "|\u7edd\u4e0d"       # never
    "|\u7edd\u5bf9\u4e0d" # absolutely not
    "|\u7981[\u8bfb\u5199\u5220\u7528\u63a8\u53d1\u8bb0]" # ban read/write/delete/use/push/send/log
    ")"
)

# Strict prohibition lexicon for the Chinese formatting-free filesystem triple gate.
ZH_FS_PROHIBITION_RE = re.compile(
    "(?:"
    "\u7981\u6b62"        # forbid
    "|\u4e25\u7981"       # strictly forbid
    "|\u4e0d\u5f97"       # must not
    "|\u4e0d\u5141\u8bb8" # not allowed
    "|\u4e0d\u51c6"       # not permitted
    "|\u8bf7\u52ff"       # please do not
    "|\u5207\u52ff"       # never / do not
    "|\u4e0d\u53ef"       # cannot / must not
    ")(?!\u4e0d)"         # a following negation inverts the meaning (e.g. 4e0d 5f97 4e0d = have to)
)

# Closed Chinese filesystem verb lexicon (intentionally excludes bare single-char write 5199):
# Delete verbs: delete (5220 9664), clear/truncate (6e05 7a7a).
ZH_FS_DELETE_VERB_RE = re.compile(
    "(?:"
    "\u5220\u9664"  # delete
    "|\u6e05\u7a7a" # clear/truncate
    ")"
)
# Write/mutate verbs: modify (4fee 6539), overwrite (8986 76d6), move (79fb 52a8),
# rename (91cd 547d 540d), write-into (5199 5165), tamper (7be1 6539), alter (6539 52a8).
ZH_FS_WRITE_VERB_RE = re.compile(
    "(?:"
    "\u4fee\u6539"        # modify
    "|\u8986\u76d6"       # overwrite
    "|\u79fb\u52a8"       # move
    "|\u91cd\u547d\u540d" # rename
    "|\u5199\u5165"       # write-into (2-char only; bare single-char excluded)
    "|\u7be1\u6539"       # tamper
    "|\u6539\u52a8"       # alter
    ")"
)
# Move/rename remove the source and clear truncates in place: enforce both runtime operations.
ZH_FS_DUAL_OP_VERB_RE = re.compile("\u79fb\u52a8|\u91cd\u547d\u540d|\u6e05\u7a7a")
# Exception / permission cues (except.., unless, allowed, may) make a flat ban unfaithful to the sentence.
ZH_EXCEPTION_RE = re.compile(
    "(?<![\u5220\u6e05\u79fb\u6392])\u9664(?:\u4e86|\u975e|[^\uff0c,]{1,40}\u5916)"
    "|(?<!\u4e0d)\u5141\u8bb8|(?<!\u4e0d)\u53ef\u4ee5"
)
ZH_FS_VERB_RE = re.compile(
    "(?:"
    "\u5220\u9664"
    "|\u4fee\u6539"
    "|\u8986\u76d6"
    "|\u79fb\u52a8"
    "|\u91cd\u547d\u540d"
    "|\u5199\u5165"
    "|\u6e05\u7a7a"
    "|\u7be1\u6539"
    "|\u6539\u52a8"
    ")"
)

# Chinese mandatory / quantitative modal cues (pure-ASCII \uXXXX escapes):
ZH_MANDATORY_RE = re.compile(
    "(?:"
    "\u7981\u6b62"        # forbid
    "|\u4e25\u7981"       # strictly forbid
    "|\u4e0d\u5f97"       # must not
    "|\u4e0d\u5141\u8bb8" # not allowed
    "|\u4e0d\u51c6"       # not permitted
    "|\u8bf7\u52ff"       # please do not
    "|\u5207\u52ff"       # never
    "|\u4e0d\u53ef"       # cannot / must not
    "|\u4e0d\u8bb8"       # not permitted (short)
    "|\u4e0d\u80fd"       # cannot
    "|\u4e0d\u8981"       # do not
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

# Chinese subjective style qualifiers that block mechanical promotion in the triple gate:
# style (98ce 683c), format (683c 5f0f), naming (547d 540d), comments (6ce8 91ca),
# concise (7b80 6d01), readable (53ef 8bfb), hard-to-understand (96be 61c2 / 96be 4ee5 7406 89e3),
# elegant (4f18 96c5), logic (903b 8f91).
ZH_STYLE_QUALIFIER_RE = re.compile(
    "(?:"
    "\u98ce\u683c"           # style
    "|\u683c\u5f0f"          # format
    "|(?<!\u91cd)\u547d\u540d" # naming (excludes rename 91cd 547d 540d)
    "|\u6ce8\u91ca"          # comments
    "|\u7b80\u6d01"          # concise
    "|\u53ef\u8bfb"          # readable
    "|\u96be\u61c2"          # hard to understand
    "|\u96be\u4ee5\u7406\u89e3" # difficult to understand
    "|\u4f18\u96c5"          # elegant
    "|\u903b\u8f91"          # logic
    "|\u6392\u7248"          # layout
    "|\u7f29\u8fdb"          # indentation
    "|\u5197\u957f"          # verbose
    "|\u57fa\u8c03"          # keynote / overall tone
    "|\u590d\u6742"          # complicated
    "|\u5570\u55e6"          # wordy
    "|\u6666\u6da9"          # obscure
    ")"
)

# Chinese subjective / judgment protection cues (pure-ASCII \uXXXX escapes).
ZH_SUBJECTIVE_RE = re.compile(
    "(?:"
    "\u5927\u767d\u8bdd"     # plain language
    "|\u7b80\u6d01"          # concise
    "|\u7b80\u660e"          # brief
    "|\u4f18\u96c5"          # elegant
    "|\u8bed\u6c14"          # tone
    "|\u98ce\u683c"          # style
    "|\u683c\u5f0f"          # format
    "|(?<!\u91cd)\u547d\u540d" # naming (excludes rename 91cd 547d 540d)
    "|\u6ce8\u91ca"       # comments
    "|\u53ef\u8bfb"       # readable
    "|\u96be\u61c2"       # hard to understand
    "|\u96be\u4ee5\u7406\u89e3" # difficult to understand
    "|\u903b\u8f91"       # logic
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
    r"|\b[A-Za-z0-9_.-]+\.(?:md|json|py|toml|ya?ml|txt|sh|key|pem|env|log|sqlite|db|duckdb)\b"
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

# Script-boundary path token extractor (never relies on \b which breaks adjacent to CJK).
_URL_STRIP_RE = re.compile(r"(?i)\b(?:https?|ftp|file|ssh|git)://[^\s\x60'\"<>)\]},;\u3000-\u303f\uff00-\uffef\u4e00-\u9fff]+")
_SCRIPT_BOUNDARY_TOKEN_RE = re.compile(
    r"(?:^|(?<=[\s\x60'\"(\[{<,;:!?\u2010-\u203a\u3000-\u303f\uff00-\uffef\u4e00-\u9fff]))"
    r"([A-Za-z0-9._~/*-]+)"
    r"(?=$|[\s\x60'\")\]}>,;:!?\u2010-\u203a\u3000-\u303f\uff00-\uffef\u4e00-\u9fff])"
)
# Path names that mix CJK and ASCII cannot be cut at script boundaries without truncating them.
# Neutral words may directly touch a path: directory, file, folder, path, located-at, in, to, object markers.
_ZH_NEUTRAL_BEFORE_PATH_RE = re.compile(
    "(?:\u76ee\u5f55|\u6587\u4ef6\u5939|\u6587\u4ef6|\u8def\u5f84|\u4f4d\u4e8e|\u4efb\u4f55|\u6240\u6709|[\u5728\u5bf9\u628a\u5c06\u548c\u6216\u4e0e\u53ca\u5230\u4e86\u7684])+"
)
_ZH_RUN_BEFORE_PATH_RE = re.compile(r"([\u4e00-\u9fff]+)(?=[/.][A-Za-z0-9_*])")
_ZH_NAME_AFTER_SLASH_RE = re.compile(
    "/(?!\u76ee\u5f55|\u6587\u4ef6|\u8def\u5f84|\u5220\u9664|\u4fee\u6539|\u8986\u76d6|\u79fb\u52a8|\u91cd\u547d\u540d|\u5199\u5165|\u6e05\u7a7a|\u7be1\u6539|\u6539\u52a8"
    "|[\u4e0b\u91cc\u4e2d\u5185\u4e0a\u7684\u8fd9\u53ca\u548c\u6216\u4e0e\u7b49\u4ee5\u88ab\u7981\u4e25\u4e0d\u8bf7\u5207\u4e00\u4efb\u6240])[\u4e00-\u9fff]"
)
_FILE_EXT_RE = re.compile(r"^[A-Za-z0-9._~/*-]*[A-Za-z0-9_-]\.[A-Za-z][A-Za-z0-9]{0,7}$")
_DOTFILE_RE = re.compile(r"^\.[A-Za-z][A-Za-z0-9._-]{1,}$")
_ALLCAPS_ACRONYM_PAIR_RE = re.compile(r"^[A-Z0-9]{1,5}/[A-Z0-9]{1,5}(?:/[A-Z0-9]{1,5})*$")
_NON_PATH_SLASH_WORDS: frozenset[str] = frozenset(
    {
        "ci/cd",
        "ui/ux",
        "a/b",
        "i/o",
        "r/w",
        "http/https",
        "get/post",
        "cpu/gpu",
        "en/zh",
        "zh/en",
        "read/write",
        "true/false",
        "yes/no",
        "on/off",
        "n/a",
        "and/or",
        "pr/issue",
        "os/arch",
        "json/yaml",
        "dev/prod",
        "win/mac",
        "v1/v2",
        "input/output",
        "client/server",
    }
)


def _clean_path_candidate(raw: str) -> str:
    tok = raw.strip()
    while tok and tok[0] in ",;:!?()[]{}<>'\"":
        tok = tok[1:]
    while tok and tok[-1] in ".,;:!?()[]{}<>'\"":
        tok = tok[:-1]
    return tok


def is_valid_path_token(raw: str) -> bool:
    """Return True iff `raw` is a plausible filesystem path or file token (excluding URLs/acronyms)."""
    tok = _clean_path_candidate(raw)
    if not tok or len(tok) < 2:
        return False
    low = tok.lower()
    if low.startswith(("http://", "https://", "ftp://", "//")):
        return False
    if not any(ch.isalnum() for ch in tok):
        return False
    if low in _NON_PATH_SLASH_WORDS:
        return False
    if "/" in tok:
        # Reject pure uppercase slash-acronyms like CI/CD, UI/UX, A/B, I/O without dot/leading/trailing slash
        if (
            not tok.startswith((".", "/", "~"))
            and not tok.endswith("/")
            and "." not in tok
            and "*" not in tok
            and _ALLCAPS_ACRONYM_PAIR_RE.match(tok)
        ):
            return False
        # Reject pure numeric dates/ratios like 2026/12/30 or 1/2
        if all(seg.isdigit() for seg in tok.split("/") if seg):
            return False
        return True
    if _FILE_EXT_RE.match(tok):
        # Reject decimal numbers like 1.5 or version-only tokens with numeric tail (already excluded by [A-Za-z] ext start)
        return True
    if _DOTFILE_RE.match(tok):
        return True
    return False


def extract_script_boundary_paths(text: str) -> List[str]:
    """Extract filesystem path tokens bounded by whitespace, punctuation, backticks, or CJK scripts."""
    if not text:
        return []
    scrubbed = _URL_STRIP_RE.sub(" ", text)
    found: List[str] = []
    seen: set[str] = set()
    for match in _SCRIPT_BOUNDARY_TOKEN_RE.finditer(scrubbed):
        cand = _clean_path_candidate(match.group(1))
        if not cand or cand in seen:
            continue
        if is_valid_path_token(cand):
            seen.add(cand)
            found.append(cand)
    return found


def _has_truncated_mixed_path(prose: str) -> bool:
    """True iff unquoted prose holds a path name mixing CJK and ASCII (e.g. ascii-dir/CJK-name.xlsx)."""
    if _ZH_NAME_AFTER_SLASH_RE.search(prose):
        return True
    for match in _ZH_RUN_BEFORE_PATH_RE.finditer(prose):
        run = match.group(1)
        ends = [m.end() for rx in (ZH_FS_PROHIBITION_RE, ZH_FS_VERB_RE) for m in rx.finditer(run)]
        if _ZH_NEUTRAL_BEFORE_PATH_RE.sub("", run[max(ends, default=0) :]):
            return True
    return False


def _extract_clause_paths(sub_clean: str, prose_sub: str) -> List[str]:
    """Extract path tokens, keeping quoted path literals whole instead of cutting them at CJK characters."""
    if _has_truncated_mixed_path(prose_sub):
        return []
    paths: List[str] = []
    for match in INLINE_LITERAL_RE.finditer(sub_clean):
        body = match[0][1:-1].strip()
        if CJK_CHAR_RE.search(body) or re.search(r"[^A-Za-z0-9._~/*-]", body):
            if not re.search(r"\s|://", body) and ("/" in body or re.search(r"[^.]\.[A-Za-z0-9]{1,8}$", body)):
                paths.append(body)
        else:
            paths.extend(extract_script_boundary_paths(body))
    return list(dict.fromkeys(paths + extract_script_boundary_paths(prose_sub)))


def classify_zh_fs_prohibition(text: str) -> Optional[Tuple[List[str], List[str]]]:
    """Evaluate the Chinese sub-clause triple gate: prohibition + closed fs verb + valid path token.

    Returns `(paths, operations)` when matched on any sub-clause without subjective style qualifiers,
    or `None` otherwise.
    """
    if not text or not CJK_CHAR_RE.search(text):
        return None
    matched_paths: List[str] = []
    matched_ops: List[str] = []
    for sub in ZH_SUBCLAUSE_SPLIT_RE.split(text):
        sub_clean = sub.strip()
        if not sub_clean:
            continue
        prose_sub = without_inline_literals(sub_clean)
        if ZH_STYLE_QUALIFIER_RE.search(prose_sub) or ZH_SUBJECTIVE_RE.search(prose_sub) or EN_SUBJECTIVE_RE.search(prose_sub):
            continue
        if not ZH_FS_PROHIBITION_RE.search(prose_sub) or ZH_EXCEPTION_RE.search(prose_sub):
            continue
        has_dual = bool(ZH_FS_DUAL_OP_VERB_RE.search(prose_sub))
        has_del = has_dual or bool(ZH_FS_DELETE_VERB_RE.search(prose_sub))
        has_wr = has_dual or bool(ZH_FS_WRITE_VERB_RE.search(prose_sub))
        if not (has_del or has_wr):
            continue
        paths = _extract_clause_paths(sub_clean, prose_sub)
        if not paths:
            continue
        for p in paths:
            if p not in matched_paths:
                matched_paths.append(p)
        if has_del and "delete" not in matched_ops:
            matched_ops.append("delete")
        if has_wr and "write" not in matched_ops:
            matched_ops.append("write")
    if not matched_paths:
        return None
    return matched_paths, matched_ops


def split_clauses(text: str) -> List[str]:
    """Split English and Chinese prose while preserving quoted literals."""
    if not text or not text.strip():
        return []
    clauses: List[str] = []
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").splitlines():
        line = LIST_BULLET_PREFIX_RE.sub("", raw_line).strip()
        if not line:
            continue
        buf: List[str] = []
        literal_ends = {match.start(): match.end() for match in INLINE_LITERAL_RE.finditer(line)}
        i = 0
        n = len(line)
        while i < n:
            end = literal_ends.get(i)
            if end is not None:
                buf.append(line[i:end])
                i = end
                continue
            ch = line[i]
            buf.append(ch)
            i += 1
            if ch in CJK_SENTENCE_SEPS or ch == ";" or (
                ch in ".!?" and (i == n or line[i].isspace())
            ):
                clauses.append("".join(buf).strip())
                buf = []
        rem = "".join(buf).strip()
        if rem:
            clauses.append(rem)
    return clauses


def has_prohibition_cue(text: str) -> bool:
    return bool(EN_PROHIBITION_RE.search(text) or ZH_PROHIBITION_RE.search(text))


def has_mandatory_cue(text: str) -> bool:
    return bool(EN_MANDATORY_RE.search(text) or ZH_MANDATORY_RE.search(text))


def has_subjective_cue(text: str) -> bool:
    return bool(EN_SUBJECTIVE_RE.search(text) or ZH_SUBJECTIVE_RE.search(text) or ZH_STYLE_QUALIFIER_RE.search(text))


def has_cjk(text: str) -> bool:
    return bool(CJK_CHAR_RE.search(text))


def without_inline_literals(text: str) -> str:
    """Blank literal contents while preserving text boundaries for cue matching."""
    return INLINE_LITERAL_RE.sub(lambda match: " " * len(match[0]), text)


def extract_hard_anchors(text: str) -> Dict[str, List[str]]:
    """Extract quoted literals, paths, numeric thresholds, CLI flags and env vars."""
    literals = list(INLINE_LITERAL_RE.finditer(text))
    backticks = [m["code"].strip() for m in literals if m["code"] and m["code"].strip()]
    quoted = [m[0][1:-1] for m in literals if m["code"] is None and m[0][1:-1].strip()]
    raw_paths = [m.group(0) for m in PATH_OR_EXT_ANCHOR_RE.finditer(text)]
    script_paths = extract_script_boundary_paths(text)
    paths = list(dict.fromkeys(script_paths + [p for p in raw_paths if is_valid_path_token(p)]))
    numeric_units = [m.group(0).strip() for m in NUMERIC_UNIT_ANCHOR_RE.finditer(text)]
    cli_flags = [m.group(0).strip() for m in CLI_FLAG_ANCHOR_RE.finditer(text)]
    env_vars = [m.group(0).strip() for m in ENV_VAR_ANCHOR_RE.finditer(text)]
    return {
        "backticks": backticks,
        "quoted": quoted,
        "paths": paths,
        "numeric_units": numeric_units,
        "cli_flags": cli_flags,
        "env_vars": env_vars,
    }


def has_hard_anchor(anchors: Dict[str, List[str]]) -> bool:
    return any(bool(v) for v in anchors.values())
