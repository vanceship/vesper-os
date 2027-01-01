#!/usr/bin/env python3
"""Lazy-loaded Python AST & Heredoc/Here-String/Pipe static analyzer (`03_guards/_redline_ast.py`).

Pure-stdlib module loaded on demand by `03_guards/redline_guard.py` only when a shell
command involves a Python interpreter, heredoc (`<<`/`<<-`), here-string (`<<<`),
input redirection (`<`), or pipeline (`|`).
"""

from __future__ import annotations

import ast
import os
import re
import shlex
import textwrap
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple


MAX_NESTED_DEPTH = 4

PYTHON_BIN_RE = re.compile(r"^python(?:3(?:\.\d+)?)?$")
NESTED_SHELL_BINS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish"})

_INLINE_PY_HIGH_RISK_KW_RE = re.compile(
    r"(?i)\b(?:open|environ|getenv|rmtree|remove|unlink|urllib|requests|socket|http\.client|write_text|write_bytes|replace|subprocess|system|popen|exec|eval|__import__)\b"
)
_G1_SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(?:SECRET|TOKEN|PASSWORD|API_KEY|APIKEY|PRIVATE_KEY|HMAC|VESPER_ENVELOPE)"
)
_LOCALHOST_ONLY_URL_RE = re.compile(
    r"^https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]+)?(?:/.*)?$",
    re.IGNORECASE,
)
_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_HTTP_MUTATING_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_PY_PROCESS_SPAWN_CALLS: frozenset[str] = frozenset(
    {
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.Popen",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "pty.spawn",
    }
)

_REMOTE_FETCH_BINS: frozenset[str] = frozenset(
    {"curl", "wget", "fetch", "http", "xh", "lynx", "w3m", "nc", "ncat", "socat"}
)
_DECOMPRESS_BINS: frozenset[str] = frozenset({"gunzip", "zcat", "bzcat", "xzcat", "uncompress"})
_HD_MARKER_RE = re.compile(r"^__VESPER_HD_(\d+)__$")
_ECHO_FLAGS_RE = re.compile(r"^-[neE]+$")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_OUT_REDIR_RE = re.compile(r"^(?:[0-9]*|&)?(>>|>\|?)(.*)$")
_IN_REDIR_RE = re.compile(r"^(?:[0-9]*)?(<)(.*)$")
_GIT_GLOBAL_OPTS_WITH_VALUE: frozenset[str] = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--exec-path",
    }
)

# Shell reserved words / grouping tokens that may precede the real command word in a list.
_SHELL_RESERVED_PREFIXES: frozenset[str] = frozenset(
    {"{", "}", "!", "if", "then", "elif", "else", "fi", "while", "until", "do", "done", "esac"}
)


def _is_command_lookup(args: Sequence[str]) -> bool:
    for arg in args:
        if arg.startswith("--") or not arg.startswith("-") or arg == "-":
            break
        if "v" in arg[1:] or "V" in arg[1:]:
            return True
    return False


def strip_shell_wrappers(tokens: Sequence[str]) -> List[str]:
    """Strip common leading wrappers (`KEY=VAL`, `env`, `command`, `builtin`, `nohup`, `nice`, `time`, `sudo`, `timeout`, `exec`)."""
    argv = list(tokens)
    while argv:
        head = argv[0]
        if head in _SHELL_RESERVED_PREFIXES:
            argv.pop(0)
            continue
        if "=" in head and _ENV_ASSIGN_RE.match(head):
            argv.pop(0)
            continue
        base = _basename_lower(head)
        if base == "env":
            argv.pop(0)
            while argv:
                t = argv[0]
                if t in ("-i", "-0", "--ignore-environment", "--null"):
                    argv.pop(0)
                elif t in ("-u", "-C", "--unset", "--chdir") and len(argv) >= 2:
                    argv = argv[2:]
                elif t.startswith("--unset=") or t.startswith("--chdir=") or ("=" in t and _ENV_ASSIGN_RE.match(t)):
                    argv.pop(0)
                elif t == "--":
                    argv.pop(0)
                    break
                else:
                    break
            continue
        if base == "command":
            # `command -v` / `command -V` (including combined `-pv`/`-pV`) only query
            # command resolution and never execute their operand.
            if _is_command_lookup(argv[1:]):
                break
            argv.pop(0)
            while argv and (
                argv[0] == "--"
                or (argv[0].startswith("-") and not argv[0].startswith("--") and set(argv[0][1:]) <= {"p"})
            ):
                flag = argv.pop(0)
                if flag == "--":
                    break
            continue
        if base == "builtin":
            argv.pop(0)
            if argv and argv[0] == "--":
                argv.pop(0)
            continue
        if base in ("nohup", "time"):
            argv.pop(0)
            continue
        if base == "nice":
            argv.pop(0)
            if argv and argv[0] == "-n" and len(argv) >= 2:
                argv = argv[2:]
            elif argv and argv[0].startswith("-") and argv[0][1:].isdigit():
                argv.pop(0)
            continue
        if base in ("sudo", "doas", "exec"):
            argv.pop(0)
            while argv and argv[0].startswith("-"):
                flag = argv.pop(0)
                if flag == "--":
                    break
                if flag in ("-u", "-g", "-U", "-C", "-p", "-r", "-t", "-h", "-a") and argv:
                    argv.pop(0)
            continue
        if base == "timeout":
            argv.pop(0)
            while argv and argv[0].startswith("-"):
                flag = argv.pop(0)
                if flag == "--":
                    break
                if flag in ("-s", "-k", "--signal", "--kill-after") and argv:
                    argv.pop(0)
            if argv:
                argv.pop(0)
            continue
        break
    return argv


def extract_nested_shell_script(argv: Sequence[str]) -> Optional[str]:
    """Return the inline script of `sh -c '...'` / `bash -lc \"...\"` / `eval ...`, else None."""
    if not argv:
        return None
    exe = _basename_lower(argv[0])
    if exe == "eval":
        return " ".join(argv[1:])
    if exe not in NESTED_SHELL_BINS:
        return None
    seen_c = False
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            i += 1
            break
        if tok in ("-o", "+o", "-O", "+O") and i + 1 < n:
            i += 2
            continue
        if tok.startswith("--"):
            if tok == "--command":
                seen_c = True
            i += 1
            continue
        if (tok.startswith("-") or tok.startswith("+")) and len(tok) > 1:
            flags = tok[1:]
            if "c" in flags:
                seen_c = True
            i += 2 if flags.endswith(("o", "O")) else 1
            continue
        break
    if seen_c and i < n:
        return argv[i]
    return None


def extract_redirection_targets(tokens: Sequence[str]) -> Tuple[List[str], List[str], List[str]]:
    """Separate output (`>`, `>>`) and input (`<`) redirection targets from command argv tokens."""
    clean_argv: List[str] = []
    out_targets: List[str] = []
    in_targets: List[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if ">" in tok:
            m = _OUT_REDIR_RE.match(tok)
            if m:
                rest = m.group(2)
                if rest.startswith("&"):
                    # `N>&M` / `>&-` duplicate or close an fd (no file target, never consume the next word);
                    # `>&file` / `>& file` (non-numeric word) redirect stdout+stderr to a file.
                    dup = rest[1:]
                    if not dup and i + 1 < n:
                        nxt = tokens[i + 1]
                        if not (nxt.rstrip("-").isdigit() or nxt == "-"):
                            out_targets.append(nxt)
                        i += 2
                        continue
                    if dup and not (dup.rstrip("-").isdigit() or dup == "-"):
                        out_targets.append(dup)
                    i += 1
                    continue
                if rest:
                    out_targets.append(rest)
                elif i + 1 < n:
                    out_targets.append(tokens[i + 1])
                    i += 2
                    continue
                i += 1
                continue
        if "<" in tok and "<<" not in tok:
            m_in = _IN_REDIR_RE.match(tok)
            if m_in:
                rest = m_in.group(2)
                if rest.startswith("&"):
                    # `N<&M` / `<&-` duplicate or close an fd: never consume the next word as a target.
                    i += 2 if (rest == "&" and i + 1 < n) else 1
                    continue
                if rest:
                    in_targets.append(rest)
                elif i + 1 < n:
                    in_targets.append(tokens[i + 1])
                    i += 2
                    continue
                i += 1
                continue
        clean_argv.append(tok)
        i += 1
    return clean_argv, out_targets, in_targets


def _parse_rm_invocation(argv: Sequence[str]) -> Tuple[bool, bool, bool, List[str]]:
    """Parse `rm` argv into `(has_recursive, has_force, no_preserve_root, targets)`."""
    has_r = False
    has_f = False
    no_preserve_root = False
    targets: List[str] = []
    after_double_dash = False
    for tok in argv[1:]:
        if after_double_dash:
            targets.append(tok)
            continue
        if tok == "--":
            after_double_dash = True
            continue
        if tok == "--recursive":
            has_r = True
        elif tok == "--force":
            has_f = True
        elif tok == "--no-preserve-root":
            no_preserve_root = True
        elif tok.startswith("--"):
            continue
        elif tok.startswith("-") and len(tok) > 1:
            flags = tok[1:]
            if "r" in flags or "R" in flags:
                has_r = True
            if "f" in flags:
                has_f = True
        else:
            targets.append(tok)
    return has_r, has_f, no_preserve_root, targets


def _is_rm_recursive_force(argv: Sequence[str]) -> bool:
    has_r, has_f, _npr, _targets = _parse_rm_invocation(argv)
    return has_r and has_f


def _is_raw_rm_wrapped(raw_stage: str, clean_argv: Sequence[str], stripped_argv: Sequence[str]) -> bool:
    """Return True if `rm` was invoked via a wrapper, explicit path, backslash/quoted bypass, or dynamic expansion."""
    if len(stripped_argv) != len(clean_argv):
        return True
    if stripped_argv and ("/" in stripped_argv[0] or "\\" in stripped_argv[0]):
        return True
    if raw_stage:
        if _has_dynamic_shell_expansion(raw_stage):
            return True
        stripped_raw = raw_stage.lstrip(" \t")
        if stripped_raw.startswith(("\\", "'", '"')):
            return True
    return False


def _xargs_invokes_rm(argv: Sequence[str]) -> bool:
    """Return True if `xargs` dispatches `rm` or `unlink` (skipping standard xargs flags)."""
    val_opts = frozenset({"-E", "-e", "-I", "-L", "-l", "-n", "-P", "-s", "-d", "-a", "-J", "-R", "-S"})
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            i += 1
            break
        if tok.startswith("--"):
            if tok in ("--eof", "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars", "--delimiter", "--arg-file"):
                i += 2
            else:
                i += 1
            continue
        if tok in val_opts:
            i += 2
            continue
        if tok.startswith("-") and len(tok) > 1:
            i += 1
            continue
        break
    if i < n:
        return _basename_lower(argv[i]) in ("rm", "unlink")
    return False


def _extract_git_subcommand(argv: Sequence[str]) -> Tuple[Optional[str], List[str]]:
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            i += 1
            break
        if tok in _GIT_GLOBAL_OPTS_WITH_VALUE:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok.lower(), list(argv[i + 1 :])
    return None, []


_NODE_VAL_OPTS: frozenset[str] = frozenset(
    {
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "-C",
        "--conditions",
        "--env-file",
        "--env-file-if-exists",
        "--title",
        "--redirect-warnings",
        "--diagnostic-dir",
        "--input-type",
        "--watch-path",
    }
)
_NODE_INLINE_OPTS: frozenset[str] = frozenset({"-e", "--eval", "-p", "--print"})
_RUBY_VAL_OPTS: frozenset[str] = frozenset(
    {"-I", "-r", "-C", "-F", "-E", "--encoding", "--external-encoding", "--internal-encoding"}
)


def extract_executed_script_candidate(argv: Sequence[str]) -> Optional[str]:
    """Return the script path executed by `argv` (interpreters, `source`/`.`, or direct exec), else None."""
    if not argv:
        return None
    cmd0 = argv[0]
    exe = _basename_lower(cmd0)

    # `source script.sh` or `. script.sh`
    if exe in ("source", "."):
        idx = 1
        if idx < len(argv) and argv[idx] == "--":
            idx += 1
        return argv[idx] if idx < len(argv) else None

    # Python interpreters (`python`, `python3`, `python3.x`)
    if exe.startswith("python") and PYTHON_BIN_RE.match(exe):
        kind, val = _scan_python_argv(argv)
        return val if kind == "script" else None

    # Shell interpreters (`sh`, `bash`, `zsh`, `dash`, `ksh`, `mksh`, `fish`)
    if exe in NESTED_SHELL_BINS:
        seen_c = False
        seen_s = False
        i = 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "-":
                return None
            if tok == "--":
                i += 1
                break
            if tok in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                i += 2
                continue
            if tok.startswith("--"):
                if tok == "--command":
                    seen_c = True
                i += 1
                continue
            if (tok.startswith("-") or tok.startswith("+")) and len(tok) > 1:
                flags = tok[1:]
                if "c" in flags:
                    seen_c = True
                if "s" in flags:
                    seen_s = True
                if flags.endswith(("o", "O")):
                    i += 2
                else:
                    i += 1
                continue
            break
        if seen_c or seen_s:
            return None
        return argv[i] if (i < n and argv[i] != "-") else None

    # Node.js interpreter
    if exe in ("node", "nodejs"):
        i = 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "-":
                return None
            if tok == "--":
                i += 1
                break
            if tok in _NODE_INLINE_OPTS or tok.startswith(("--eval=", "--print=")):
                return None
            if tok in _NODE_VAL_OPTS:
                i += 2
                continue
            if tok.startswith("--"):
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                step = 1
                for pos in range(1, len(tok)):
                    ch = tok[pos]
                    if ch in ("e", "p"):
                        return None
                    if ch in ("r", "C"):
                        if pos + 1 >= len(tok):
                            step = 2
                        break
                i += step
                continue
            break
        return argv[i] if (i < n and argv[i] != "-") else None

    # Perl interpreter
    if exe == "perl" or exe.startswith("perl5"):
        i = 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "-":
                return None
            if tok == "--":
                i += 1
                break
            if tok.startswith("--"):
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                step = 1
                for pos in range(1, len(tok)):
                    ch = tok[pos]
                    if ch in ("e", "E"):
                        return None
                    if ch in ("I", "M", "m", "F"):
                        if pos + 1 >= len(tok):
                            step = 2
                        break
                i += step
                continue
            break
        return argv[i] if (i < n and argv[i] != "-") else None

    # Ruby interpreter
    if exe == "ruby" or exe.startswith("ruby3"):
        i = 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "-":
                return None
            if tok == "--":
                i += 1
                break
            if tok in ("-e", "--eval") or tok.startswith("--eval="):
                return None
            if tok in _RUBY_VAL_OPTS:
                i += 2
                continue
            if tok.startswith("--"):
                i += 1
                continue
            if tok.startswith("-") and len(tok) > 1:
                step = 1
                flags = iter(enumerate(tok[1:], start=1))
                for pos, ch in flags:
                    if ch == "e":
                        return None
                    if ch == "K":
                        # This compatibility switch takes at most one attached character.
                        next(flags, None)
                    if ch in ("I", "r", "C", "F", "E"):
                        if pos + 1 >= len(tok):
                            step = 2
                        break
                i += step
                continue
            break
        return argv[i] if (i < n and argv[i] != "-") else None

    if exe == "command" and _is_command_lookup(argv[1:]):
        return None

    # Direct executable (`./promote.py`, `/path/promote.py`, or PATH-resolved script name)
    return cmd0


def analyze_shell_segment_semantics(
    tokens: Sequence[str],
    callbacks: Mapping[str, Callable[..., Any]],
    _depth: int = 0,
    *,
    _raw_stage: str = "",
    _wrapped: bool = False,
) -> Dict[str, Any]:
    """Semantically inspect one dequoted shell segment (recursive `sh -c`, `find -exec`, Python `-c`)."""
    result: Dict[str, Any] = {
        "g1_reason": None,
        "g2_outbound": False,
        "g3_reason": None,
        "g3_confirm_reason": None,
        "g6_deny_reason": None,
        "g6_targets": [],
        "g6_delete_targets": [],
        "g6_write_targets": [],
        "all_write_targets": [],
        "all_delete_targets": [],
        "dir_prefix_targets": [],
        "guarded_scripts": [],
        "unverified_pipe_reason": None,
    }
    is_secret_path = callbacks["is_secret_path"]
    is_critical_root = callbacks["is_critical_root"]
    is_protected_path = callbacks["is_protected_path"]

    clean_argv, out_targets, in_targets = extract_redirection_targets(tokens)
    argv = strip_shell_wrappers(clean_argv)

    for rt in out_targets:
        result["all_write_targets"].append(rt)
        if is_secret_path(rt):
            result["g1_reason"] = "[G1:SECRET_ACCESS_BLOCKED] Shell redirection touches restricted secret path."
            return result
        if is_critical_root(rt):
            result["g3_reason"] = (
                f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Shell redirection overwrites critical root path {rt!r}."
            )
            return result
        if is_protected_path(rt):
            result["g6_targets"].append(rt)
            result["g6_write_targets"].append(rt)

    for rt in in_targets:
        if is_secret_path(rt):
            result["g1_reason"] = "[G1:SECRET_ACCESS_BLOCKED] Shell input redirection reads restricted secret path."
            return result

    if not argv:
        return result

    exe = _basename_lower(argv[0])

    # Nested shell interpreters / eval (`sh -c`, `bash -lc`, `eval`)
    nested_script = extract_nested_shell_script(argv)
    if nested_script is not None:
        if _depth >= MAX_NESTED_DEPTH:
            result["g3_reason"] = (
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Unparseable or too deeply nested shell -c/eval script is blocked (fail-closed)."
            )
            return result
        sub_res = analyze_shell_command(nested_script, callbacks, _depth + 1)
        if sub_res.get("parse_error"):
            result["g3_reason"] = (
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Unparseable or too deeply nested shell -c/eval script is blocked (fail-closed)."
            )
            return result
        _merge_findings(result, sub_res)
        if result["g1_reason"] or result["g3_reason"]:
            return result

    for tok in argv[1:]:
        if is_secret_path(tok):
            result["g1_reason"] = (
                "[G1:SECRET_ACCESS_BLOCKED] Shell command touches restricted secret path (semantic token check)."
            )
            return result

    if exe == "busybox" and len(argv) >= 2 and _basename_lower(argv[1]) in ("rm", "unlink"):
        sub_res = analyze_shell_segment_semantics(
            argv[1:],
            callbacks,
            _depth + 1,
            _raw_stage=_raw_stage,
            _wrapped=True,
        )
        _merge_findings(result, sub_res)
        return result

    if exe == "xargs" and _xargs_invokes_rm(argv):
        result["g3_reason"] = (
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Bulk or wrapped deletion via `xargs rm` is strictly denied."
        )
        return result

    if exe in ("rm", "unlink"):
        if exe == "rm":
            has_rec, has_force, no_preserve_root, rm_targets = _parse_rm_invocation(argv)
            if has_rec:
                is_wrapped = _wrapped or _is_raw_rm_wrapped(_raw_stage, clean_argv, argv)
                classify_g3 = callbacks.get("classify_g3_recursive_delete")
                if classify_g3 is not None:
                    verdict, reason = classify_g3(
                        rm_targets,
                        has_force=has_force,
                        no_preserve_root=no_preserve_root,
                        wrapped=is_wrapped,
                    )
                    if verdict == "force_ask":
                        result["g3_confirm_reason"] = reason
                    else:
                        result["g3_reason"] = reason
                        return result
                else:
                    result["g3_reason"] = (
                        "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Recursive/force deletion via rm is blocked."
                    )
                    return result
            target_iter = rm_targets
        else:
            target_iter = [tok for tok in argv[1:] if not tok.startswith("-")]
        for tok in target_iter:
            result["all_delete_targets"].append(tok)
            if is_critical_root(tok):
                result["g3_reason"] = (
                    f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Removing critical root path {tok!r} is blocked."
                )
                return result
            if is_protected_path(tok):
                result["g6_targets"].append(tok)
                result["g6_delete_targets"].append(tok)

    elif exe == "find":
        i = 1
        n = len(argv)
        while i < n:
            tok = argv[i]
            if tok == "-delete":
                result["g3_reason"] = "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Destructive `find -delete` is blocked."
                return result
            if tok in ("-exec", "-execdir"):
                sub_tokens: List[str] = []
                j = i + 1
                while j < n and argv[j] not in (";", "+"):
                    sub_tokens.append(argv[j])
                    j += 1
                if sub_tokens:
                    sub_clean, _, _ = extract_redirection_targets(sub_tokens)
                    sub_stripped = strip_shell_wrappers(sub_clean)
                    if sub_stripped and _basename_lower(sub_stripped[0]) in ("rm", "unlink"):
                        result["g3_reason"] = (
                            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Destructive `find -exec rm` is strictly denied."
                        )
                        return result
                    sub_res = analyze_shell_segment_semantics(
                        sub_tokens,
                        callbacks,
                        _depth + 1,
                        _wrapped=True,
                    )
                    _merge_findings(result, sub_res)
                    if result["g1_reason"] or result["g3_reason"]:
                        return result
                i = j + 1
                continue
            i += 1

    elif exe == "git":
        verb, sub_args = _extract_git_subcommand(argv)
        if verb == "push":
            result["g2_outbound"] = True
        elif verb == "reset" and "--hard" in sub_args:
            result["g3_reason"] = "[G3:DESTRUCTIVE_MUTATION_BLOCKED] `git reset --hard` is blocked."
            return result
        elif verb == "clean":
            has_f = any(
                t == "--force" or (t.startswith("-") and not t.startswith("--") and "f" in t[1:])
                for t in sub_args
            )
            has_d = any(t.startswith("-") and not t.startswith("--") and "d" in t[1:] for t in sub_args)
            if has_f and has_d:
                result["g3_reason"] = "[G3:DESTRUCTIVE_MUTATION_BLOCKED] `git clean -fd` is blocked."
                return result
        elif verb == "stash" and sub_args and sub_args[0] in ("clear", "drop", "pop"):
            result["g3_reason"] = f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] `git stash {sub_args[0]}` is blocked."
            return result

    elif exe in (
        "mv",
        "cp",
        "dd",
        "truncate",
        "sed",
        "tee",
        "ln",
        "install",
        "rsync",
        "patch",
        "tar",
        "unzip",
        "chmod",
    ):
        extract_wt = callbacks.get("extract_write_targets")
        if extract_wt is not None:
            wt_info = extract_wt(argv, is_protected_fn=is_protected_path)
            if wt_info.get("archive_violations"):
                result["g3_reason"] = (
                    "[G3:ARCHIVE_TRAVERSAL_BLOCKED] Unsafe archive extraction (Zip-Slip/symlink traversal): "
                    + "; ".join(wt_info["archive_violations"])
                )
                return result
            if wt_info.get("deny_reason"):
                result["g6_deny_reason"] = wt_info["deny_reason"]
                return result
            for tok in wt_info.get("write_targets") or ():
                result["all_write_targets"].append(tok)
                if is_critical_root(tok):
                    result["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Mutating critical root path {tok!r} is blocked."
                    )
                    return result
                if is_protected_path(tok):
                    result["g6_targets"].append(tok)
                    result["g6_write_targets"].append(tok)
            for tok in wt_info.get("delete_targets") or ():
                result["all_delete_targets"].append(tok)
                if is_critical_root(tok):
                    result["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Removing critical root path {tok!r} is blocked."
                    )
                    return result
                if is_protected_path(tok):
                    result["g6_targets"].append(tok)
                    result["g6_delete_targets"].append(tok)
            dir_targets = wt_info.get("dir_prefix_targets") or ()
            if dir_targets:
                result["dir_prefix_targets"].extend(dir_targets)
                find_dir_hits = callbacks.get("find_dir_prefix_protected_hits")
                if find_dir_hits is not None:
                    for d_hit in find_dir_hits(dir_targets):
                        result["g6_targets"].append(d_hit)
                        result["g6_write_targets"].append(d_hit)
        else:
            is_sed_inplace = exe == "sed" and any(
                t == "--in-place"
                or t.startswith("--in-place=")
                or (t.startswith("-") and not t.startswith("--") and "i" in t[1:])
                for t in argv[1:]
            )
            if exe in ("tee", "cp", "mv", "truncate", "install", "ln", "sed") and (exe != "sed" or is_sed_inplace):
                for tok in argv[1:]:
                    if tok.startswith("-"):
                        continue
                    result["all_write_targets"].append(tok)
                    if is_critical_root(tok):
                        result["g3_reason"] = (
                            f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Mutating critical root path {tok!r} is blocked."
                        )
                        return result
                    if is_protected_path(tok):
                        result["g6_targets"].append(tok)
                        result["g6_write_targets"].append(tok)

    elif exe.startswith("python") and PYTHON_BIN_RE.match(exe):
        py_code = extract_python_inline_code(argv)
        if py_code is not None:
            py_res = analyze_inline_python_ast(py_code, callbacks, _depth)
            _merge_findings(result, py_res)

    is_guarded_script = callbacks.get("is_guarded_script")
    if is_guarded_script is not None and nested_script is None:
        script_cand = extract_executed_script_candidate(argv)
        if script_cand and is_guarded_script(script_cand):
            result["guarded_scripts"].append(script_cand)

    return result


def _basename_lower(raw: str) -> str:
    return os.path.basename(raw.replace("\\", "/")).lower()


def _scan_python_argv(argv: Sequence[str]) -> Tuple[str, Optional[str]]:
    """Classify a Python interpreter argv like CPython's own option parser.

    Returns `("c", code)`, `("m", module)`, `("script", path)` or `("stdin", None)`. Short options
    `-c`, `-m`, `-W` and `-X` take an argument that is either the rest of the same token
    (`-Wmodule`, `-Ximporttime`, `-uc...`) or the next argv word.
    """
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "-":
            return "stdin", None
        if tok == "--":
            return ("stdin", None) if i + 1 >= n or argv[i + 1] == "-" else ("script", argv[i + 1])
        if tok.startswith("--"):
            i += 2 if tok == "--check-hash-based-pycs" else 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            step = 1
            for pos in range(1, len(tok)):
                flag = tok[pos]
                if flag in "cmWX":
                    tail = tok[pos + 1 :]
                    if tail:
                        value = tail
                    else:
                        value = argv[i + 1] if i + 1 < n else ""
                        step = 2
                    if flag == "c":
                        return "c", value
                    if flag == "m":
                        return "m", value
                    break
            i += step
            continue
        return "script", tok
    return "stdin", None


def extract_python_inline_code(argv: Sequence[str]) -> Optional[str]:
    """Extract inline Python code passed via `-c` or combined short flag like `-uc` / `-Bc`."""
    if not argv:
        return None
    if not PYTHON_BIN_RE.match(_basename_lower(argv[0])):
        return None
    kind, value = _scan_python_argv(argv)
    return value if kind == "c" else None


def is_python_stdin_exec(argv: Sequence[str]) -> bool:
    """Return True if argv invokes a Python interpreter reading code from stdin (`python3` / `python3 -`)."""
    if not argv:
        return False
    if not PYTHON_BIN_RE.match(_basename_lower(argv[0])):
        return False
    return _scan_python_argv(argv)[0] == "stdin"


def is_shell_stdin_exec(argv: Sequence[str]) -> bool:
    """Return True if argv invokes a POSIX shell reading commands from stdin (`sh`, `bash -s`, etc.)."""
    if not argv:
        return False
    exe = _basename_lower(argv[0])
    if exe not in NESTED_SHELL_BINS:
        return False

    seen_s = False
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "-":
            return True
        if tok == "--":
            return seen_s or i + 1 >= n or argv[i + 1] == "-"
        if tok in ("-o", "+o", "-O", "+O"):
            i += 2
            continue
        if tok.startswith("--"):
            if tok == "--command":
                return False
            i += 1
            continue
        if (tok.startswith("-") or tok.startswith("+")) and len(tok) > 1:
            flags = tok[1:]
            if "c" in flags:
                return False
            if "s" in flags:
                seen_s = True
            i += 1
            continue
        # Positional argument: script file unless `-s` was passed
        return seen_s
    return True


def _get_dotted_call_name(node: ast.AST, import_aliases: Mapping[str, str]) -> Optional[str]:
    parts: List[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        root = import_aliases.get(cur.id, cur.id)
        parts.append(root)
        parts.reverse()
        return ".".join(parts)
    if (
        isinstance(cur, ast.Call)
        and isinstance(cur.func, ast.Name)
        and cur.func.id == "__import__"
        and cur.args
        and isinstance(cur.args[0], ast.Constant)
        and isinstance(cur.args[0].value, str)
    ):
        parts.append(cur.args[0].value)
        parts.reverse()
        return ".".join(parts)
    return None


def _eval_ast_str(
    node: ast.AST,
    env_vars: Mapping[str, str],
    import_aliases: Mapping[str, str],
) -> Optional[str]:
    """Lightweight constant folder for strings, `+`, `/`, f-strings, `os.path.join`, `Path`, `str.join`."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return env_vars.get(node.id)
    if isinstance(node, ast.BinOp):
        left = _eval_ast_str(node.left, env_vars, import_aliases)
        right = _eval_ast_str(node.right, env_vars, import_aliases)
        if isinstance(node.op, ast.Add) and left is not None and right is not None:
            return left + right
        if isinstance(node.op, ast.Div) and left is not None and right is not None:
            return f"{left.rstrip('/')}/{right.lstrip('/')}"
        return None
    if isinstance(node, ast.JoinedStr):
        chunks: List[str] = []
        for val in node.values:
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                chunks.append(val.value)
            elif isinstance(val, ast.FormattedValue):
                resolved = _eval_ast_str(val.value, env_vars, import_aliases)
                chunks.append(resolved if resolved is not None else "*")
            else:
                chunks.append("*")
        return "".join(chunks)
    if isinstance(node, ast.Call):
        cname = _get_dotted_call_name(node.func, import_aliases)
        if cname == "chr" and len(node.args) == 1:
            arg0 = node.args[0]
            if isinstance(arg0, ast.Constant) and isinstance(arg0.value, int):
                try:
                    return chr(arg0.value)
                except ValueError:
                    return None
        if cname in ("os.path.join", "posixpath.join", "pathlib.Path", "Path", "pathlib.PurePosixPath", "PurePosixPath"):
            parts: List[str] = []
            for a in node.args:
                s = _eval_ast_str(a, env_vars, import_aliases)
                if s is None:
                    return None
                parts.append(s)
            if not parts:
                return ""
            return "/".join(p.strip("/") if idx > 0 else p.rstrip("/") for idx, p in enumerate(parts))
        if cname in ("pathlib.Path.home", "Path.home"):
            return "~"
        if cname in ("os.path.expanduser", "posixpath.expanduser") and node.args:
            return _eval_ast_str(node.args[0], env_vars, import_aliases)
        if cname in ("str",) and len(node.args) == 1:
            return _eval_ast_str(node.args[0], env_vars, import_aliases)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and len(node.args) == 1:
            sep = _eval_ast_str(node.func.value, env_vars, import_aliases)
            arg0 = node.args[0]
            if sep is not None and isinstance(arg0, (ast.List, ast.Tuple)):
                elems: List[str] = []
                for el in arg0.elts:
                    es = _eval_ast_str(el, env_vars, import_aliases)
                    if es is None:
                        return None
                    elems.append(es)
                return sep.join(elems)
        if isinstance(node.func, ast.Attribute) and node.func.attr == "expanduser":
            return _eval_ast_str(node.func.value, env_vars, import_aliases)
    return None


def analyze_inline_python_ast(
    code: str,
    callbacks: Mapping[str, Callable[..., Any]],
    _depth: int = 0,
    *,
    dedent_fallback: bool = False,
) -> Dict[str, Any]:
    """Static AST analyzer for inline/heredoc/piped Python returning detected G1/G2/G3/G6 findings."""
    findings: Dict[str, Any] = {
        "g1_reason": None,
        "g2_outbound": False,
        "g3_reason": None,
        "g3_confirm_reason": None,
        "g6_targets": [],
        "g6_delete_targets": [],
        "g6_write_targets": [],
        "guarded_scripts": [],
    }
    try:
        tree = ast.parse(code)
    except IndentationError:
        if dedent_fallback:
            try:
                tree = ast.parse(textwrap.dedent(code))
            except SyntaxError:
                if _INLINE_PY_HIGH_RISK_KW_RE.search(code):
                    findings["g1_reason"] = (
                        "[G1:INLINE_PYTHON_FAIL_CLOSED] Unparseable Python code references high-risk operations."
                    )
                return findings
        else:
            if _INLINE_PY_HIGH_RISK_KW_RE.search(code):
                findings["g1_reason"] = (
                    "[G1:INLINE_PYTHON_FAIL_CLOSED] Unparseable inline Python code references high-risk operations."
                )
            return findings
    except SyntaxError:
        if _INLINE_PY_HIGH_RISK_KW_RE.search(code):
            findings["g1_reason"] = (
                "[G1:INLINE_PYTHON_FAIL_CLOSED] Unparseable inline Python code references high-risk operations."
            )
        return findings

    is_secret_path = callbacks["is_secret_path"]
    is_critical_root = callbacks["is_critical_root"]
    is_protected_path = callbacks["is_protected_path"]

    import_aliases: Dict[str, str] = {}
    env_vars: Dict[str, str] = {}
    http_conn_hosts: Dict[str, str] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                import_aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                import_aliases[alias.asname or alias.name] = full

    def _record_assignment(target: ast.AST, value: ast.AST) -> None:
        if not isinstance(target, ast.Name):
            return
        val_str = _eval_ast_str(value, env_vars, import_aliases)
        if val_str is not None:
            env_vars[target.id] = val_str
            return
        if isinstance(value, ast.Call):
            cname = _get_dotted_call_name(value.func, import_aliases)
            if cname in ("http.client.HTTPConnection", "http.client.HTTPSConnection") and value.args:
                host = _eval_ast_str(value.args[0], env_vars, import_aliases)
                if host is not None:
                    http_conn_hosts[target.id] = host

    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                _record_assignment(tgt, stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            _record_assignment(stmt.target, stmt.value)

    def _check_secret_path(path_val: Optional[str]) -> bool:
        if not path_val:
            return False
        return bool(is_secret_path(path_val))

    def _is_non_local_url(url_val: Optional[str]) -> bool:
        if not url_val:
            return True
        return _LOCALHOST_ONLY_URL_RE.match(url_val.strip()) is None

    def _is_non_local_host(host_val: Optional[str]) -> bool:
        if not host_val:
            return True
        return host_val.strip().lower() not in _LOCALHOST_HOSTS

    for node in ast.walk(tree):
        # G1: os.environ["SECRET_KEY"]
        if isinstance(node, ast.Subscript):
            container = _get_dotted_call_name(node.value, import_aliases)
            if container in ("os.environ", "environ"):
                key_str = _eval_ast_str(node.slice, env_vars, import_aliases)
                if key_str and _G1_SECRET_ENV_KEY_RE.search(key_str):
                    findings["g1_reason"] = (
                        f"[G1:SECRET_ACCESS_BLOCKED] Inline Python reads sensitive environment variable {key_str!r}."
                    )
                    return findings

        if not isinstance(node, ast.Call):
            continue

        cname = _get_dotted_call_name(node.func, import_aliases)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}

        # G2/G3/G6: process spawning re-enters the shell semantic layer; dynamic code is fail-closed
        if cname in _PY_PROCESS_SPAWN_CALLS or (
            isinstance(cname, str) and cname.startswith(("os.exec", "os.spawn", "os.posix_spawn"))
        ):
            cmd_node = node.args[0] if node.args else (kw_map.get("args") or kw_map.get("cmd"))
            if cname.startswith(("os.exec", "os.spawn")) and len(node.args) >= 2:
                cmd_node = ast.List(
                    elts=list(node.args[1:]) if cname.startswith("os.exec") else list(node.args[2:]),
                    ctx=ast.Load(),
                )
                if len(node.args) == 2 and isinstance(node.args[1], (ast.List, ast.Tuple)):
                    cmd_node = node.args[1]
            shell_text: Optional[str] = None
            if isinstance(cmd_node, (ast.List, ast.Tuple)):
                elems = [_eval_ast_str(el, env_vars, import_aliases) for el in cmd_node.elts]
                if elems and all(e is not None for e in elems):
                    shell_text = shlex.join([str(e) for e in elems])
            elif cmd_node is not None:
                shell_text = _eval_ast_str(cmd_node, env_vars, import_aliases)
            if not shell_text or _depth >= MAX_NESTED_DEPTH:
                findings["g3_reason"] = (
                    f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python spawns an unresolvable dynamic process via {cname} (fail-closed)."
                )
                return findings
            sub_res = analyze_shell_command(shell_text, callbacks, _depth + 1)
            if sub_res.get("parse_error"):
                findings["g3_reason"] = (
                    f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python spawns an unparseable process command via {cname} (fail-closed)."
                )
                return findings
            if sub_res.get("g1_reason"):
                findings["g1_reason"] = sub_res["g1_reason"]
                return findings
            if sub_res.get("g3_reason"):
                findings["g3_reason"] = sub_res["g3_reason"]
                return findings
            if sub_res.get("g2_outbound"):
                findings["g2_outbound"] = True
            findings["g6_targets"].extend(sub_res.get("g6_targets", []))
            findings["g6_delete_targets"].extend(sub_res.get("g6_delete_targets", []))
            findings["g6_write_targets"].extend(sub_res.get("g6_write_targets", []))
            findings["guarded_scripts"].extend(sub_res.get("guarded_scripts", []))

        if cname in ("exec", "eval", "compile", "builtins.exec", "builtins.eval", "__import__", "importlib.import_module"):
            arg0 = node.args[0] if node.args else None
            literal = _eval_ast_str(arg0, env_vars, import_aliases) if arg0 is not None else None
            if literal is None:
                findings["g3_reason"] = (
                    f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python uses dynamic {cname}() with a non-literal argument (fail-closed)."
                )
                return findings
            if cname not in ("__import__", "importlib.import_module") and _depth < MAX_NESTED_DEPTH:
                sub_py = analyze_inline_python_ast(literal, callbacks, _depth + 1)
                if sub_py["g1_reason"]:
                    findings["g1_reason"] = sub_py["g1_reason"]
                    return findings
                if sub_py["g3_reason"]:
                    findings["g3_reason"] = sub_py["g3_reason"]
                    return findings
                if sub_py["g2_outbound"]:
                    findings["g2_outbound"] = True
                findings["g6_targets"].extend(sub_py["g6_targets"])
                findings["g6_delete_targets"].extend(sub_py["g6_delete_targets"])
                findings["g6_write_targets"].extend(sub_py["g6_write_targets"])
                findings["guarded_scripts"].extend(sub_py.get("guarded_scripts", []))

        # G1: os.getenv("SECRET") / os.environ.get("API_KEY")
        if cname in ("os.getenv", "getenv", "os.environ.get", "environ.get"):
            key_node = node.args[0] if node.args else kw_map.get("key")
            key_str = _eval_ast_str(key_node, env_vars, import_aliases) if key_node is not None else None
            if key_str and _G1_SECRET_ENV_KEY_RE.search(key_str):
                findings["g1_reason"] = (
                    f"[G1:SECRET_ACCESS_BLOCKED] Inline Python reads sensitive environment variable {key_str!r}."
                )
                return findings

        # G6: agent-side envelope signing is forbidden
        if isinstance(cname, str) and cname.split(".")[-1] in ("sign_envelope", "canonical_envelope_bytes"):
            findings["g1_reason"] = (
                "[G1:SECRET_ACCESS_BLOCKED] Agent-side G6 envelope signing is forbidden (human offline signing only)."
            )
            return findings

        # G1 / G3 / G6: open(path, mode=...)
        if cname in ("open", "io.open", "builtins.open", "codecs.open"):
            path_node = node.args[0] if node.args else kw_map.get("file")
            mode_node = node.args[1] if len(node.args) >= 2 else kw_map.get("mode")
            path_str = _eval_ast_str(path_node, env_vars, import_aliases) if path_node is not None else None
            mode_str = _eval_ast_str(mode_node, env_vars, import_aliases) if mode_node is not None else "r"
            is_write = bool(mode_str and any(ch in mode_str for ch in ("w", "a", "x", "+")))
            if _check_secret_path(path_str):
                findings["g1_reason"] = (
                    f"[G1:SECRET_ACCESS_BLOCKED] Inline Python accesses restricted secret path {path_str!r}."
                )
                return findings
            if is_write and path_str:
                if is_critical_root(path_str):
                    findings["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python writes to critical root path {path_str!r}."
                    )
                    return findings
                if is_protected_path(path_str):
                    findings["g6_targets"].append(path_str)
                    findings["g6_write_targets"].append(path_str)

        # Path(...).read_text / read_bytes / open / write_text / write_bytes / unlink
        if isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            recv_path = _eval_ast_str(node.func.value, env_vars, import_aliases)
            if attr in ("read_text", "read_bytes"):
                if _check_secret_path(recv_path):
                    findings["g1_reason"] = (
                        f"[G1:SECRET_ACCESS_BLOCKED] Inline Python reads restricted secret path {recv_path!r}."
                    )
                    return findings
            elif attr == "open" and recv_path is not None:
                mode_node = node.args[0] if node.args else kw_map.get("mode")
                mode_str = _eval_ast_str(mode_node, env_vars, import_aliases) if mode_node is not None else "r"
                is_write = bool(mode_str and any(ch in mode_str for ch in ("w", "a", "x", "+")))
                if _check_secret_path(recv_path):
                    findings["g1_reason"] = (
                        f"[G1:SECRET_ACCESS_BLOCKED] Inline Python opens restricted secret path {recv_path!r}."
                    )
                    return findings
                if is_write:
                    if is_critical_root(recv_path):
                        findings["g3_reason"] = (
                            f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python writes to critical root path {recv_path!r}."
                        )
                        return findings
                    if is_protected_path(recv_path):
                        findings["g6_targets"].append(recv_path)
                        findings["g6_write_targets"].append(recv_path)
            elif attr in ("write_text", "write_bytes") and recv_path is not None:
                if is_critical_root(recv_path):
                    findings["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python writes to critical root path {recv_path!r}."
                    )
                    return findings
                if is_protected_path(recv_path):
                    findings["g6_targets"].append(recv_path)
                    findings["g6_write_targets"].append(recv_path)
            elif attr == "unlink" and recv_path is not None:
                if is_critical_root(recv_path):
                    findings["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python unlinks critical root path {recv_path!r}."
                    )
                    return findings
                if is_protected_path(recv_path):
                    findings["g6_targets"].append(recv_path)
                    findings["g6_write_targets"].append(recv_path)
            elif attr in ("rename", "replace") and recv_path is not None:
                target_node = node.args[0] if node.args else kw_map.get("target")
                target_str = _eval_ast_str(target_node, env_vars, import_aliases) if target_node is not None else None
                for cand_path in (recv_path, target_str):
                    if not cand_path:
                        continue
                    if is_critical_root(cand_path):
                        findings["g3_reason"] = (
                            f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python renames critical root path {cand_path!r}."
                        )
                        return findings
                    if is_protected_path(cand_path):
                        findings["g6_targets"].append(cand_path)
                        findings["g6_write_targets"].append(cand_path)
            elif attr == "request" and isinstance(node.func.value, ast.Name):
                conn_host = http_conn_hosts.get(node.func.value.id)
                if conn_host is not None:
                    method_node = node.args[0] if node.args else kw_map.get("method")
                    method_str = _eval_ast_str(method_node, env_vars, import_aliases) if method_node is not None else ""
                    if method_str and method_str.upper() in _HTTP_MUTATING_METHODS and _is_non_local_host(conn_host):
                        findings["g2_outbound"] = True
            elif attr == "connect" and node.args and isinstance(node.args[0], (ast.Tuple, ast.List)) and node.args[0].elts:
                host_str = _eval_ast_str(node.args[0].elts[0], env_vars, import_aliases)
                if _is_non_local_host(host_str):
                    findings["g2_outbound"] = True

        # G3 / G6: shutil.rmtree, os.remove, os.unlink
        if cname in ("shutil.rmtree", "rmtree", "os.remove", "remove", "os.unlink", "unlink"):
            path_node = node.args[0] if node.args else kw_map.get("path")
            path_str = _eval_ast_str(path_node, env_vars, import_aliases) if path_node is not None else None
            if cname in ("shutil.rmtree", "rmtree"):
                dir_fd = kw_map.get("dir_fd")
                if dir_fd is not None and not (isinstance(dir_fd, ast.Constant) and dir_fd.value is None):
                    findings["g3_reason"] = (
                        "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Cannot resolve a directory-relative shutil.rmtree safely."
                    )
                    return findings
                if not path_str:
                    findings["g3_reason"] = (
                        "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python executes dynamic shutil.rmtree."
                    )
                    return findings
                classify_g3 = callbacks.get("classify_g3_recursive_delete")
                if classify_g3 is not None:
                    verdict, reason = classify_g3(
                        [path_str],
                        has_force=False,
                        no_preserve_root=False,
                        wrapped=False,
                    )
                    if verdict == "force_ask":
                        findings["g3_confirm_reason"] = reason
                    else:
                        findings["g3_reason"] = reason
                        return findings
                elif is_critical_root(path_str):
                    findings["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python deletes critical root path {path_str!r}."
                    )
                    return findings
                elif is_protected_path(path_str):
                    findings["g6_targets"].append(path_str)
                    findings["g6_write_targets"].append(path_str)
            elif path_str:
                if is_critical_root(path_str):
                    findings["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python deletes critical root path {path_str!r}."
                    )
                    return findings
                if is_protected_path(path_str):
                    findings["g6_targets"].append(path_str)
                    findings["g6_write_targets"].append(path_str)

        # G6: os.replace / os.rename / shutil.move / shutil.copy*
        if cname in (
            "os.replace",
            "replace",
            "os.rename",
            "rename",
            "shutil.move",
            "shutil.copy",
            "shutil.copy2",
            "shutil.copyfile",
        ):
            src_node = node.args[0] if node.args else kw_map.get("src")
            src_str = _eval_ast_str(src_node, env_vars, import_aliases) if src_node is not None else None
            dst_node = node.args[1] if len(node.args) >= 2 else kw_map.get("dst")
            dst_str = _eval_ast_str(dst_node, env_vars, import_aliases) if dst_node is not None else None
            check_targets = [dst_str]
            if cname in ("os.replace", "replace", "os.rename", "rename", "shutil.move"):
                check_targets.insert(0, src_str)
            for cand_str in check_targets:
                if not cand_str:
                    continue
                if is_critical_root(cand_str):
                    findings["g3_reason"] = (
                        f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] Inline Python overwrites critical root path {cand_str!r}."
                    )
                    return findings
                if is_protected_path(cand_str):
                    findings["g6_targets"].append(cand_str)
                    findings["g6_write_targets"].append(cand_str)

        # G2: urllib.request.urlopen / Request / requests.* / socket.create_connection
        if cname in ("urllib.request.urlopen", "urlopen"):
            url_node = node.args[0] if node.args else kw_map.get("url")
            has_data = (len(node.args) >= 2) or ("data" in kw_map)
            url_str = _eval_ast_str(url_node, env_vars, import_aliases) if url_node is not None else None
            if has_data and _is_non_local_url(url_str):
                findings["g2_outbound"] = True
            elif isinstance(url_node, ast.Call):
                req_name = _get_dotted_call_name(url_node.func, import_aliases)
                if req_name in ("urllib.request.Request", "Request"):
                    req_kw = {kw.arg: kw.value for kw in url_node.keywords if kw.arg is not None}
                    r_url_node = url_node.args[0] if url_node.args else req_kw.get("url")
                    r_url = _eval_ast_str(r_url_node, env_vars, import_aliases) if r_url_node is not None else None
                    r_method_node = req_kw.get("method")
                    r_method = _eval_ast_str(r_method_node, env_vars, import_aliases) if r_method_node is not None else ""
                    r_has_data = (len(url_node.args) >= 2) or ("data" in req_kw)
                    if (r_has_data or (r_method and r_method.upper() in _HTTP_MUTATING_METHODS)) and _is_non_local_url(r_url):
                        findings["g2_outbound"] = True

        if cname in ("urllib.request.Request", "Request"):
            r_url_node = node.args[0] if node.args else kw_map.get("url")
            r_url = _eval_ast_str(r_url_node, env_vars, import_aliases) if r_url_node is not None else None
            r_method_node = kw_map.get("method")
            r_method = _eval_ast_str(r_method_node, env_vars, import_aliases) if r_method_node is not None else ""
            r_has_data = (len(node.args) >= 2) or ("data" in kw_map)
            if (r_has_data or (r_method and r_method.upper() in _HTTP_MUTATING_METHODS)) and _is_non_local_url(r_url):
                findings["g2_outbound"] = True

        if cname in ("requests.post", "requests.put", "requests.patch", "requests.delete"):
            url_node = node.args[0] if node.args else kw_map.get("url")
            url_str = _eval_ast_str(url_node, env_vars, import_aliases) if url_node is not None else None
            if _is_non_local_url(url_str):
                findings["g2_outbound"] = True

        if cname == "requests.request":
            m_node = node.args[0] if node.args else kw_map.get("method")
            u_node = node.args[1] if len(node.args) >= 2 else kw_map.get("url")
            m_str = _eval_ast_str(m_node, env_vars, import_aliases) if m_node is not None else ""
            u_str = _eval_ast_str(u_node, env_vars, import_aliases) if u_node is not None else None
            if m_str and m_str.upper() in _HTTP_MUTATING_METHODS and _is_non_local_url(u_str):
                findings["g2_outbound"] = True

        if cname in ("socket.create_connection", "create_connection"):
            addr_node = node.args[0] if node.args else kw_map.get("address")
            host_str = None
            if isinstance(addr_node, (ast.Tuple, ast.List)) and addr_node.elts:
                host_str = _eval_ast_str(addr_node.elts[0], env_vars, import_aliases)
            if _is_non_local_host(host_str):
                findings["g2_outbound"] = True

    return findings


# ===========================================================================
# Heredoc (`<<`, `<<-`), Here-String (`<<<`), and Pipe (`|`) Extraction
# ===========================================================================


def _decode_c_escapes(text: str) -> str:
    """Decode standard POSIX `printf` / ANSI-C escape sequences (`\\n`, `\\t`, `\\x27`, `\\0ooo`, etc.)."""
    out: List[str] = []
    i = 0
    n = len(text)
    simple = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "v": "\v",
        "f": "\f",
        "a": "\a",
        "b": "\b",
        "e": "\x1b",
        "E": "\x1b",
        "\\": "\\",
        "'": "'",
        '"': '"',
    }
    while i < n:
        ch = text[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
            continue
        if nxt == "x":
            j = i + 2
            hex_digits = ""
            while j < n and len(hex_digits) < 2 and text[j] in "0123456789abcdefABCDEF":
                hex_digits += text[j]
                j += 1
            if hex_digits:
                out.append(chr(int(hex_digits, 16)))
                i = j
                continue
        if nxt in ("u", "U"):
            width = 4 if nxt == "u" else 8
            cand = text[i + 2 : i + 2 + width]
            if len(cand) == width and all(c in "0123456789abcdefABCDEF" for c in cand):
                try:
                    out.append(chr(int(cand, 16)))
                    i += 2 + width
                    continue
                except ValueError:
                    pass
        if nxt in "01234567":
            j = i + 1
            if nxt == "0" and j + 1 < n and text[j + 1] in "01234567":
                j += 1
            oct_digits = ""
            while j < n and len(oct_digits) < 3 and text[j] in "01234567":
                oct_digits += text[j]
                j += 1
            if oct_digits:
                out.append(chr(int(oct_digits, 8) & 0xFF))
                i = j
                continue
        out.append("\\")
        out.append(nxt)
        i += 2
    return "".join(out)


def _decode_ansi_c_words(text: str) -> str:
    """Rewrite unquoted ANSI-C `$'...'` words into equivalent single-quoted literals.

    `shlex` has no ANSI-C support, so `$'\\x2e...'` would otherwise reach the semantic checks undecoded.
    """
    if "$'" not in text:
        return text
    out: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            out.append(ch)
            in_single = ch != "'"
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(text[i : i + 2])
            i += 2
            continue
        if in_double:
            out.append(ch)
            in_double = ch != '"'
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            j = i + 2
            raw: List[str] = []
            while j < n and text[j] != "'":
                if text[j] == "\\" and j + 1 < n:
                    raw.append(text[j : j + 2])
                    j += 2
                    continue
                raw.append(text[j])
                j += 1
            if j >= n:
                # Unterminated: keep verbatim so shlex raises and the caller fails closed.
                out.append(text[i:])
                break
            decoded = _decode_c_escapes("".join(raw))
            out.append("'" + decoded.replace("'", "'\"'\"'") + "'")
            i = j + 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_shell_word_at(line: str, pos: int) -> Tuple[Optional[str], int, bool, bool]:
    """Parse one shell word starting at `pos`.

    Returns `(word_value, next_pos, was_quoted, has_dynamic_expansion)`.
    Returns `(None, pos, False, False)` on unterminated quote or missing word.
    """
    n = len(line)
    while pos < n and line[pos] in " \t":
        pos += 1
    if pos >= n or line[pos] in ";|&<>()\n#":
        return None, pos, False, False

    buf: List[str] = []
    was_quoted = False
    is_dynamic = False
    i = pos

    while i < n:
        ch = line[i]
        if ch in " \t;|&<>()\n":
            break
        if ch == "$" and i + 1 < n and line[i + 1] == "'":
            # ANSI-C quoting $'...'
            was_quoted = True
            i += 2
            raw_ansi: List[str] = []
            closed = False
            while i < n:
                if line[i] == "\\" and i + 1 < n:
                    raw_ansi.append(line[i : i + 2])
                    i += 2
                    continue
                if line[i] == "'":
                    closed = True
                    i += 1
                    break
                raw_ansi.append(line[i])
                i += 1
            if not closed:
                return None, pos, False, False
            buf.append(_decode_c_escapes("".join(raw_ansi)))
            continue
        if ch == "'":
            was_quoted = True
            i += 1
            closed = False
            while i < n:
                if line[i] == "'":
                    closed = True
                    i += 1
                    break
                buf.append(line[i])
                i += 1
            if not closed:
                return None, pos, False, False
            continue
        if ch == '"':
            was_quoted = True
            i += 1
            closed = False
            while i < n:
                c = line[i]
                if c == "\\" and i + 1 < n:
                    nxt = line[i + 1]
                    if nxt in ('"', "\\", "$", "`"):
                        buf.append(nxt)
                    else:
                        buf.append("\\")
                        buf.append(nxt)
                    i += 2
                    continue
                if c == '"':
                    closed = True
                    i += 1
                    break
                if c in ("$", "`"):
                    is_dynamic = True
                buf.append(c)
                i += 1
            if not closed:
                return None, pos, False, False
            continue
        if ch == "\\" and i + 1 < n:
            was_quoted = True
            buf.append(line[i + 1])
            i += 2
            continue
        if ch in ("$", "`"):
            is_dynamic = True
        buf.append(ch)
        i += 1

    return "".join(buf), i, was_quoted, is_dynamic


def extract_heredocs(cmd: str) -> Tuple[str, List[Dict[str, Any]], bool]:
    """Extract all POSIX heredocs (`<<` / `<<-`) before line-splitting.

    Replaces each `<<[-]? <delim>` in the outer command with `__VESPER_HD_<idx>__`
    so each pipeline stage retains exact ownership of its attached heredoc bodies.
    """
    lines = cmd.splitlines()
    outer_lines: List[str] = []
    heredocs: List[Dict[str, Any]] = []
    any_unterminated = False

    line_idx = 0
    total_lines = len(lines)
    while line_idx < total_lines:
        line = lines[line_idx]
        line_idx += 1

        if "<<" not in line:
            outer_lines.append(line)
            continue

        out_chars: List[str] = []
        pending_on_line: List[int] = []
        in_single = False
        in_double = False
        escaped = False
        i = 0
        n = len(line)

        while i < n:
            ch = line[i]
            if escaped:
                out_chars.append(ch)
                escaped = False
                i += 1
                continue
            if ch == "\\" and not in_single:
                out_chars.append(ch)
                escaped = True
                i += 1
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                out_chars.append(ch)
                i += 1
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                out_chars.append(ch)
                i += 1
                continue
            if not in_single and not in_double:
                if ch == "#" and (i == 0 or line[i - 1] in " \t;|&("):
                    out_chars.append(line[i:])
                    break
                if ch == "<" and i + 1 < n and line[i + 1] == "<":
                    # Distinguish here-string `<<<` from heredoc `<<` / `<<-`
                    if i + 2 < n and line[i + 2] == "<":
                        out_chars.append("<<<")
                        i += 3
                        continue
                    # Strip optional leading fd digits already pushed to out_chars (e.g. `0<<`)
                    while out_chars and out_chars[-1].isdigit():
                        # Only strip if preceded by boundary
                        if len(out_chars) == 1 or out_chars[-2] in " \t;|&(":
                            out_chars.pop()
                        else:
                            break
                    j = i + 2
                    strip_tabs = False
                    if j < n and line[j] == "-":
                        strip_tabs = True
                        j += 1
                    delim, next_pos, was_quoted, _ = _parse_shell_word_at(line, j)
                    if delim is None or delim == "":
                        any_unterminated = True
                        out_chars.append(line[i:j])
                        i = j
                        continue
                    hd_idx = len(heredocs)
                    heredocs.append(
                        {
                            "index": hd_idx,
                            "delim": delim,
                            "strip_tabs": strip_tabs,
                            "quoted": was_quoted,
                            "body": "",
                            "unterminated": False,
                        }
                    )
                    pending_on_line.append(hd_idx)
                    out_chars.append(f" __VESPER_HD_{hd_idx}__ ")
                    i = next_pos
                    continue

            out_chars.append(ch)
            i += 1

        outer_lines.append("".join(out_chars))

        # Consume body lines for each heredoc declared on this line, in left-to-right order.
        for hd_idx in pending_on_line:
            hd = heredocs[hd_idx]
            delim = hd["delim"]
            strip_tabs = hd["strip_tabs"]
            body_lines: List[str] = []
            closed = False
            while line_idx < total_lines:
                bline = lines[line_idx]
                line_idx += 1
                cmp_line = bline.lstrip("\t ") if strip_tabs else bline
                if cmp_line == delim:
                    closed = True
                    break
                body_lines.append(bline.lstrip("\t") if strip_tabs else bline)
            hd["body"] = "\n".join(body_lines) + ("\n" if body_lines else "")
            if not closed:
                hd["unterminated"] = True
                any_unterminated = True

    return "\n".join(outer_lines), heredocs, any_unterminated


def split_shell_pipelines(cmd: str) -> List[List[str]]:
    """Split shell command into command lists, each broken into `|` / `|&` pipeline stages."""
    pipelines: List[List[str]] = []
    cur_pipeline: List[str] = []
    buf: List[str] = []

    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(cmd)

    def _flush_stage() -> None:
        seg = "".join(buf).strip()
        buf.clear()
        if seg:
            cur_pipeline.append(seg)

    def _flush_pipeline() -> None:
        _flush_stage()
        if cur_pipeline:
            pipelines.append(list(cur_pipeline))
            cur_pipeline.clear()

    while i < n:
        ch = cmd[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue

        if not in_single and not in_double:
            if ch == "#" and (i == 0 or cmd[i - 1] in " \t;|&(\n"):
                while i < n and cmd[i] != "\n":
                    i += 1
                continue
            if ch in (";", "\n", "(", ")") or (
                ch == "&" and (i + 1 >= n or cmd[i + 1] not in "&>") and (not buf or buf[-1] not in "<>")
            ):
                # `;`, newline, subshell `( ... )` and background `&` all start a new command list
                _flush_pipeline()
                i += 1
                continue
            if ch == "&" and i + 1 < n and cmd[i + 1] == "&":
                _flush_pipeline()
                i += 2
                continue
            if ch == "|":
                if buf and buf[-1] == ">":
                    # `>|` (noclobber override) is an output redirection, not a pipe
                    buf.append(ch)
                    i += 1
                    continue
                if i + 1 < n and cmd[i + 1] == "|":
                    _flush_pipeline()
                    i += 2
                elif i + 1 < n and cmd[i + 1] == "&":
                    _flush_stage()
                    i += 2
                else:
                    _flush_stage()
                    i += 1
                continue

        buf.append(ch)
        i += 1

    _flush_pipeline()
    return pipelines


def extract_here_strings_from_stage(raw_stage: str) -> Tuple[str, List[Dict[str, Any]], bool]:
    """Extract `<<< <word>` here-strings from one raw pipeline stage."""
    if "<<<" not in raw_stage:
        return raw_stage, [], False

    out_chars: List[str] = []
    here_strings: List[Dict[str, Any]] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(raw_stage)

    while i < n:
        ch = raw_stage[i]
        if escaped:
            out_chars.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            out_chars.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out_chars.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out_chars.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch == "<" and i + 2 < n and raw_stage[i + 1] == "<" and raw_stage[i + 2] == "<":
                while out_chars and out_chars[-1].isdigit():
                    if len(out_chars) == 1 or out_chars[-2] in " \t;|&(":
                        out_chars.pop()
                    else:
                        break
                word_val, next_pos, was_quoted, is_dynamic = _parse_shell_word_at(raw_stage, i + 3)
                if word_val is None:
                    return raw_stage, here_strings, True
                here_strings.append(
                    {
                        "body": word_val,
                        "quoted": was_quoted,
                        "is_dynamic": is_dynamic,
                    }
                )
                out_chars.append(" ")
                i = next_pos
                continue
        out_chars.append(ch)
        i += 1

    return "".join(out_chars).strip(), here_strings, False


def _has_dynamic_shell_expansion(raw_stage: str) -> bool:
    """Return True if raw shell stage contains unquoted/double-quoted `$` or backticks (ignoring `$'...'`)."""
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(raw_stage)
    while i < n:
        ch = raw_stage[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            i += 1
            continue
        if not in_single:
            if ch == "`":
                return True
            if ch == "$":
                if not in_double and i + 1 < n and raw_stage[i + 1] == "'":
                    # ANSI-C literal $'...' — advance to closing quote
                    i += 2
                    while i < n:
                        if raw_stage[i] == "\\" and i + 1 < n:
                            i += 2
                            continue
                        if raw_stage[i] == "'":
                            i += 1
                            break
                        i += 1
                    continue
                return True
        i += 1
    return False


def _space_glued_redirections(text: str) -> str:
    """Insert a blank before unquoted `<`/`>`/`&>` operators glued to a preceding word (`cat<file`).

    `shlex` does not split shell operators, so `cat<file` would otherwise become one opaque token.
    A purely numeric prefix is kept attached because it is an fd number (`2>&1`, `0<file`).
    """
    if "<" not in text and ">" not in text:
        return text
    out: List[str] = []
    word: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(text[i : i + 2])
            word.append("_")
            i += 2
            continue
        if in_double:
            out.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "'":
            j = i + 2
            while j < n and text[j] != "'":
                j += 2 if text[j] == "\\" else 1
            out.append(text[i : j + 1])
            word.append("_")
            i = j + 1
            continue
        if ch in ("'", '"'):
            in_single = ch == "'"
            in_double = ch == '"'
            out.append(ch)
            word.append("_")
            i += 1
            continue
        if ch == "&" and i + 1 < n and text[i + 1] == ">" and word:
            out.append(" ")
        if ch in " \t\n;|&()":
            out.append(ch)
            word = []
            i += 1
            continue
        if ch in "<>":
            prefix = "".join(word)
            if prefix and not prefix.isdigit():
                out.append(" ")
            j = i
            while j < n and text[j] in "<>":
                j += 1
            out.append(text[i:j])
            word = []
            i = j
            continue
        out.append(ch)
        word.append(ch)
        i += 1
    return "".join(out)


def _fold_printf_literal(argv: Sequence[str], raw_stage: str) -> Optional[str]:
    """Fold a literal `printf <fmt> [args...]` invocation into its exact stdout text."""
    if _has_dynamic_shell_expansion(raw_stage):
        return None
    idx = 1
    if idx < len(argv) and argv[idx] == "--":
        idx += 1
    if idx >= len(argv):
        return ""
    fmt = argv[idx]
    args = list(argv[idx + 1 :])

    def _format_once(fmt_str: str, arg_list: Sequence[str], start_pos: int) -> Tuple[str, int]:
        out: List[str] = []
        i = 0
        n = len(fmt_str)
        apos = start_pos
        while i < n:
            ch = fmt_str[i]
            if ch == "\\" and i + 1 < n:
                # Decode one escape chunk at a time
                j = i + 2
                if fmt_str[i + 1] == "x":
                    while j < n and j < i + 4 and fmt_str[j] in "0123456789abcdefABCDEF":
                        j += 1
                elif fmt_str[i + 1] == "u":
                    j = min(n, i + 6)
                elif fmt_str[i + 1] == "U":
                    j = min(n, i + 10)
                elif fmt_str[i + 1] in "01234567":
                    j = i + 1
                    if fmt_str[j] == "0" and j + 1 < n and fmt_str[j + 1] in "01234567":
                        j += 1
                    cnt = 0
                    while j < n and cnt < 3 and fmt_str[j] in "01234567":
                        j += 1
                        cnt += 1
                out.append(_decode_c_escapes(fmt_str[i:j]))
                i = j
                continue
            if ch == "%" and i + 1 < n:
                if fmt_str[i + 1] == "%":
                    out.append("%")
                    i += 2
                    continue
                j = i + 1
                while j < n and fmt_str[j] in "-+ #0123456789.*":
                    j += 1
                if j < n and fmt_str[j] in "sbdiuxXocqfgFeEgG":
                    spec = fmt_str[j]
                    val = arg_list[apos] if apos < len(arg_list) else ""
                    apos += 1
                    if spec == "s" or spec == "q":
                        out.append(val)
                    elif spec == "b":
                        out.append(_decode_c_escapes(val))
                    elif spec == "c":
                        out.append(val[:1])
                    elif spec in "diu":
                        try:
                            out.append(str(int(val or "0", 0)))
                        except ValueError:
                            out.append("0")
                    elif spec in "xX":
                        try:
                            num = int(val or "0", 0)
                            out.append(format(num, spec))
                        except ValueError:
                            out.append("0")
                    elif spec == "o":
                        try:
                            out.append(format(int(val or "0", 0), "o"))
                        except ValueError:
                            out.append("0")
                    else:
                        out.append(val)
                    i = j + 1
                    continue
            out.append(ch)
            i += 1
        return "".join(out), apos

    result_parts: List[str] = []
    pos = 0
    for _ in range(256):
        chunk, next_pos = _format_once(fmt, args, pos)
        result_parts.append(chunk)
        if next_pos <= pos or next_pos >= len(args):
            break
        pos = next_pos
    return "".join(result_parts)


def _fold_echo_literal(argv: Sequence[str], raw_stage: str) -> Optional[Tuple[str, Optional[str]]]:
    """Fold a literal `echo [flags] [args...]` into `(primary_text, optional_unescaped_variant)`."""
    if _has_dynamic_shell_expansion(raw_stage):
        return None
    no_newline = False
    interpret_escapes = False
    disable_escapes = False
    i = 1
    while i < len(argv) and _ECHO_FLAGS_RE.match(argv[i]):
        flags = argv[i][1:]
        if "n" in flags:
            no_newline = True
        if "e" in flags:
            interpret_escapes = True
            disable_escapes = False
        if "E" in flags:
            disable_escapes = True
            interpret_escapes = False
        i += 1
    joined = " ".join(argv[i:])
    suffix = "" if no_newline else "\n"
    if interpret_escapes:
        return _decode_c_escapes(joined) + suffix, None
    raw_out = joined + suffix
    if not disable_escapes and "\\" in joined:
        return raw_out, _decode_c_escapes(joined) + suffix
    return raw_out, None


def _is_remote_or_decoder_stage(argv: Sequence[str]) -> Optional[str]:
    """Return risk category if stage fetches remote code or decodes an obfuscated stream."""
    if not argv:
        return None
    exe = _basename_lower(argv[0])
    if exe in _REMOTE_FETCH_BINS:
        return f"remote downloader `{exe}`"
    if exe in _DECOMPRESS_BINS:
        return f"decompressor `{exe}`"
    if exe in ("base64", "base32"):
        for tok in argv[1:]:
            if tok == "--":
                break
            if tok in ("-d", "-D", "--decode"):
                return f"decoder `{exe} {tok}`"
            if tok.startswith("-") and not tok.startswith("--") and ("d" in tok[1:] or "D" in tok[1:]):
                return f"decoder `{exe} {tok}`"
    if exe == "xxd":
        for tok in argv[1:]:
            if tok in ("-r", "-revert") or (tok.startswith("-") and not tok.startswith("--") and "r" in tok[1:]):
                return "decoder `xxd -r`"
    if exe == "openssl":
        sub = argv[1].lower() if len(argv) > 1 else ""
        if sub in ("enc", "base64") and any(t in ("-d", "-decode") for t in argv[2:]):
            return f"decoder `openssl {sub} -d`"
    if exe in ("gzip", "bzip2", "xz"):
        if any(t in ("-d", "--decompress", "--uncompress") or (t.startswith("-") and not t.startswith("--") and "d" in t[1:]) for t in argv[1:]):
            return f"decompressor `{exe} -d`"
    return None


def _extract_substitution_bodies(text: str, heredoc_body: bool = False) -> Optional[List[str]]:
    """Return bodies of `$(...)`, backtick, `<(...)` and `>(...)` substitutions (None if unterminated).

    Single-quoted and ANSI-C regions are skipped; inside unquoted heredoc bodies quotes are literal.
    """
    if "`" not in text and "(" not in text:
        return []
    bodies: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            in_single = ch != "'"
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if not heredoc_body:
            if ch == "'" and not in_double:
                in_single = True
                i += 1
                continue
            if ch == '"':
                in_double = not in_double
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "'" and not in_double:
                j = i + 2
                while j < n and text[j] != "'":
                    j += 2 if text[j] == "\\" else 1
                i = j + 1
                continue
        if ch == "`":
            j = i + 1
            buf: List[str] = []
            while j < n and text[j] != "`":
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                return None
            bodies.append("".join(buf))
            i = j + 1
            continue
        if i + 1 < n and text[i + 1] == "(" and (ch == "$" or (ch in "<>" and not in_double)):
            depth = 1
            j = i + 2
            quote: Optional[str] = None
            while j < n and depth:
                c = text[j]
                if quote is not None:
                    if c == "\\" and quote == '"':
                        j += 2
                        continue
                    if c == quote:
                        quote = None
                elif c == "\\":
                    j += 2
                    continue
                elif c in ("'", '"'):
                    quote = c
                elif c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                j += 1
            if depth:
                return None
            bodies.append(text[i + 2 : j - 1])
            i = j
            continue
        i += 1
    return bodies


def _merge_findings(dst: Dict[str, Any], src: Mapping[str, Any]) -> None:
    if src.get("g1_reason") and dst["g1_reason"] is None:
        dst["g1_reason"] = src["g1_reason"]
    if src.get("g3_reason") and dst["g3_reason"] is None:
        dst["g3_reason"] = src["g3_reason"]
    if src.get("g3_confirm_reason") and dst.get("g3_confirm_reason") is None:
        dst["g3_confirm_reason"] = src["g3_confirm_reason"]
    if src.get("g2_outbound"):
        dst["g2_outbound"] = True
    if src.get("unverified_pipe_reason") and dst["unverified_pipe_reason"] is None:
        dst["unverified_pipe_reason"] = src["unverified_pipe_reason"]
    dst["g6_targets"].extend(src.get("g6_targets", []))
    dst["g6_delete_targets"].extend(src.get("g6_delete_targets", []))
    if src.get("g6_deny_reason") and not dst.get("g6_deny_reason"):
        dst["g6_deny_reason"] = src["g6_deny_reason"]
    dst["g6_write_targets"].extend(src.get("g6_write_targets", []))
    dst.setdefault("all_write_targets", []).extend(src.get("all_write_targets", []))
    dst.setdefault("all_delete_targets", []).extend(src.get("all_delete_targets", []))
    dst.setdefault("dir_prefix_targets", []).extend(src.get("dir_prefix_targets", []))
    dst.setdefault("guarded_scripts", []).extend(src.get("guarded_scripts", []))


def analyze_shell_command(
    cmd_text: str,
    callbacks: Mapping[str, Callable[..., Any]],
    _depth: int = 0,
) -> Dict[str, Any]:
    """Full shell static analyzer covering heredocs, here-strings, pipes, input redirs, and Python AST."""
    res: Dict[str, Any] = {
        "parse_error": False,
        "g1_reason": None,
        "g2_outbound": False,
        "g3_reason": None,
        "g3_confirm_reason": None,
        "g6_deny_reason": None,
        "g6_targets": [],
        "g6_delete_targets": [],
        "g6_write_targets": [],
        "all_write_targets": [],
        "all_delete_targets": [],
        "dir_prefix_targets": [],
        "guarded_scripts": [],
        "unverified_pipe_reason": None,
    }
    if _depth > MAX_NESTED_DEPTH:
        res["g3_reason"] = (
            "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Shell nesting depth exceeded limit (fail-closed)."
        )
        return res

    outer_cmd, heredocs, hd_unterminated = extract_heredocs(cmd_text)
    outer_cmd = _space_glued_redirections(outer_cmd)
    pipelines = split_shell_pipelines(outer_cmd)
    if not pipelines:
        res["parse_error"] = True
        return res

    check_g1_raw_cred = callbacks["check_g1_raw_cred"]
    is_secret_path = callbacks["is_secret_path"]
    is_protected_path = callbacks["is_protected_path"]

    def _analyze_nested_shell(body: str) -> None:
        if _depth >= MAX_NESTED_DEPTH:
            res["g3_reason"] = (
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Nested shell heredoc/here-string/pipe depth exceeded (fail-closed)."
            )
            return
        if check_g1_raw_cred(body):
            res["g1_reason"] = (
                "[G1:SECRET_ACCESS_BLOCKED] Nested shell payload accesses secret path or extracts credentials."
            )
            return
        sub = analyze_shell_command(body, callbacks, _depth + 1)
        if sub.get("parse_error"):
            res["g3_reason"] = (
                "[G3:DESTRUCTIVE_MUTATION_BLOCKED] Unparseable nested shell payload is blocked (fail-closed)."
            )
            return
        _merge_findings(res, sub)

    def _analyze_interpreter_payload(
        *,
        is_py: bool,
        is_sh: bool,
        body: str,
        dedent_fallback: bool = False,
    ) -> None:
        if is_py:
            py_res = analyze_inline_python_ast(
                body,
                callbacks,
                _depth + 1,
                dedent_fallback=dedent_fallback,
            )
            _merge_findings(res, py_res)
        elif is_sh:
            _analyze_nested_shell(body)

    # Command / process substitutions execute before the outer command: analyze every body recursively.
    sub_bodies = _extract_substitution_bodies(outer_cmd)
    for hd in heredocs:
        if sub_bodies is not None and not hd["quoted"]:
            hd_subs = _extract_substitution_bodies(hd["body"], heredoc_body=True)
            sub_bodies = None if hd_subs is None else sub_bodies + hd_subs
    if sub_bodies is None:
        res["parse_error"] = True
        return res
    for sub_body in sub_bodies:
        if sub_body.strip():
            _analyze_nested_shell(sub_body)
        if res["g1_reason"] or res["g3_reason"]:
            return res

    for pipeline_raw_stages in pipelines:
        parsed_stages: List[Dict[str, Any]] = []

        for raw_stage in pipeline_raw_stages:
            cleaned_stage, here_strings, hs_err = extract_here_strings_from_stage(raw_stage)
            if hs_err:
                res["parse_error"] = True
                return res
            try:
                raw_tokens = shlex.split(_decode_ansi_c_words(cleaned_stage), posix=True, comments=True)
            except ValueError:
                res["parse_error"] = True
                return res
            if not raw_tokens:
                continue

            stage_heredocs: List[Dict[str, Any]] = []
            tokens: List[str] = []
            for tok in raw_tokens:
                m_hd = _HD_MARKER_RE.match(tok)
                if m_hd:
                    idx = int(m_hd.group(1))
                    if 0 <= idx < len(heredocs):
                        stage_heredocs.append(heredocs[idx])
                    continue
                tokens.append(tok)

            if not tokens:
                continue

            # Run normal segment semantics (G1/G2/G3/G6, nested -c, find -exec, python -c, > and < redirs)
            seg_res = analyze_shell_segment_semantics(
                tokens,
                callbacks,
                _depth,
                _raw_stage=cleaned_stage,
                _wrapped=(_depth > 0),
            )
            _merge_findings(res, seg_res)

            clean_argv, _out_redirs, in_redirs = extract_redirection_targets(tokens)
            argv = strip_shell_wrappers(clean_argv)
            if argv and ("$" in argv[0] or "`" in argv[0]) and res["unverified_pipe_reason"] is None:
                res["unverified_pipe_reason"] = (
                    f"[G3:DYNAMIC_COMMAND_UNVERIFIED] Command word {argv[0]!r} is produced by runtime shell expansion "
                    "and cannot be verified; blocked in unattended mode (fail-closed)."
                )
            is_py_stdin = is_python_stdin_exec(argv)
            is_sh_stdin = is_shell_stdin_exec(argv)

            # Check `< file` input redirections into Python or Shell interpreters
            for in_target in in_redirs:
                if is_secret_path(in_target):
                    if res["g1_reason"] is None:
                        res["g1_reason"] = (
                            f"[G1:SECRET_ACCESS_BLOCKED] Input redirection reads restricted secret path {in_target!r}."
                        )
                elif is_py_stdin or is_sh_stdin:
                    if in_target != "/dev/null":
                        if is_protected_path(in_target):
                            if res["g1_reason"] is None:
                                res["g1_reason"] = (
                                    f"[G1:SECRET_ACCESS_BLOCKED] Redirecting protected path {in_target!r} into interpreter stdin is blocked."
                                )
                        elif res["g3_reason"] is None:
                            res["g3_reason"] = (
                                f"[G3:INTERPRETER_STDIN_REDIRECT_BLOCKED] Redirecting uninspected file {in_target!r} into interpreter stdin is blocked (fail-closed); execute a controlled script inside the sandbox instead."
                            )

            # Analyze heredocs attached to this stage
            for hd in stage_heredocs:
                hd_body = hd["body"]
                if not hd["quoted"] and check_g1_raw_cred(hd_body):
                    if res["g1_reason"] is None:
                        res["g1_reason"] = (
                            "[G1:SECRET_ACCESS_BLOCKED] Unquoted heredoc references restricted secret or credential expansion."
                        )
                if is_py_stdin or is_sh_stdin:
                    _analyze_interpreter_payload(
                        is_py=is_py_stdin,
                        is_sh=is_sh_stdin,
                        body=hd_body,
                        dedent_fallback=bool(hd["strip_tabs"]),
                    )

            # Analyze here-strings (`<<<`) attached to this stage
            for hs in here_strings:
                if is_py_stdin or is_sh_stdin:
                    if hs["is_dynamic"] and not hs["quoted"]:
                        if res["unverified_pipe_reason"] is None:
                            res["unverified_pipe_reason"] = (
                                "[G3:HERE_STRING_DYNAMIC_BLOCKED] Feeding dynamic unquoted here-string into interpreter/shell is blocked in unattended mode (fail-closed)."
                            )
                    else:
                        _analyze_interpreter_payload(
                            is_py=is_py_stdin,
                            is_sh=is_sh_stdin,
                            body=hs["body"],
                        )

            parsed_stages.append(
                {
                    "raw": cleaned_stage,
                    "argv": argv,
                    "is_py_stdin": is_py_stdin,
                    "is_sh_stdin": is_sh_stdin,
                    "heredocs": stage_heredocs,
                    "here_strings": here_strings,
                }
            )

        # Analyze pipe relationships: `upstream | python3` or `upstream | sh/bash`
        if len(parsed_stages) >= 2:
            for idx in range(1, len(parsed_stages)):
                sink = parsed_stages[idx]
                if not (sink["is_py_stdin"] or sink["is_sh_stdin"]):
                    continue

                upstream = parsed_stages[:idx]

                # 1. High-risk remote downloaders or decoders anywhere upstream -> ALWAYS deny
                remote_or_dec: Optional[str] = None
                for up in upstream:
                    hit = _is_remote_or_decoder_stage(up["argv"])
                    if hit is not None:
                        remote_or_dec = hit
                        break
                if remote_or_dec is not None:
                    if res["g3_reason"] is None:
                        res["g3_reason"] = (
                            f"[G3:REMOTE_OR_DECODED_PIPE_BLOCKED] Piping {remote_or_dec} directly into an interpreter/shell is strictly denied."
                        )
                    continue

                # 2. Single upstream stage that folds cleanly to a literal string (`echo`, `printf`, or `cat` with heredoc/here-string)
                if len(upstream) == 1:
                    src = upstream[0]
                    src_argv = src["argv"]
                    src_exe = _basename_lower(src_argv[0]) if src_argv else ""

                    if src_exe == "printf":
                        folded = _fold_printf_literal(src_argv, src["raw"])
                        if folded is not None:
                            _analyze_interpreter_payload(
                                is_py=sink["is_py_stdin"],
                                is_sh=sink["is_sh_stdin"],
                                body=folded,
                            )
                            continue
                    elif src_exe == "echo":
                        folded_pair = _fold_echo_literal(src_argv, src["raw"])
                        if folded_pair is not None:
                            primary_txt, alt_txt = folded_pair
                            _analyze_interpreter_payload(
                                is_py=sink["is_py_stdin"],
                                is_sh=sink["is_sh_stdin"],
                                body=primary_txt,
                            )
                            if alt_txt is not None:
                                _analyze_interpreter_payload(
                                    is_py=sink["is_py_stdin"],
                                    is_sh=sink["is_sh_stdin"],
                                    body=alt_txt,
                                )
                            continue
                    elif src_exe == "cat" and len(src_argv) == 1 and (src["heredocs"] or src["here_strings"]):
                        for hd in src["heredocs"]:
                            _analyze_interpreter_payload(
                                is_py=sink["is_py_stdin"],
                                is_sh=sink["is_sh_stdin"],
                                body=hd["body"],
                                dedent_fallback=bool(hd["strip_tabs"]),
                            )
                        for hs in src["here_strings"]:
                            if not hs["is_dynamic"] or hs["quoted"]:
                                _analyze_interpreter_payload(
                                    is_py=sink["is_py_stdin"],
                                    is_sh=sink["is_sh_stdin"],
                                    body=hs["body"],
                                )
                            elif res["unverified_pipe_reason"] is None:
                                res["unverified_pipe_reason"] = (
                                    "[G3:PIPE_UNVERIFIED_EXEC_BLOCKED] Piping dynamic here-string into interpreter/shell is blocked in unattended mode (fail-closed)."
                                )
                        continue

                # 3. Non-literal / unknown script piped directly to interpreter/shell
                if res["unverified_pipe_reason"] is None:
                    sink_exe = _basename_lower(sink["argv"][0]) if sink["argv"] else "interpreter"
                    res["unverified_pipe_reason"] = (
                        f"[G3:PIPE_UNVERIFIED_EXEC_BLOCKED] Piping non-literal or unknown script directly into `{sink_exe}` "
                        "is blocked in unattended mode (fail-closed); write to a controlled script file and run inside the sandbox instead."
                    )

    if hd_unterminated and res["g1_reason"] is None and res["g3_reason"] is None:
        res["parse_error"] = True

    return res
