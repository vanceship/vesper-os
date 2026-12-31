#!/usr/bin/env python3
"""Lazy-loaded exact write-target extractor for the 13-command write shim preset (`03_guards/_redline_write_targets.py`).

Pure-stdlib sibling module loaded on demand ONLY when a shell command invokes one of the
13 write-capable utilities (`rm`, `mv`, `cp`, `dd`, `truncate`, `sed`, `tee`, `ln`,
`install`, `rsync`, `patch`, `tar`, `unzip`) or `chmod`. Never imported on benign
`read_file` or ASCII `git status` fast paths.

Directory-prefix intersection uses pure normalized path prefixes (`os.walk == 0`).
Archive inspection (`tarfile` / `zipfile`) is lazy-imported only on `tar -x` / `unzip`.
"""

from __future__ import annotations

import os
import posixpath
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

WRITE_TARGET_COMMANDS: frozenset[str] = frozenset(
    {
        "rm",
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
    }
)

_MAX_PATCH_FILE_BYTES = 2 * 1024 * 1024
_MAX_ARCHIVE_MEMBERS = 4096

# Matches sed w/W write commands (standalone or after ; / newline) and s<d>...<d>...<d>[flags]w <file>
_SED_W_CMD_RE = re.compile(r"(?:^|[;\n])\s*(?:[0-9$,/\\.+*-]+\s*)?[wW]\s+([^\s;\n]+)")
_SED_SUBST_W_RE = re.compile(r"(?:^|[;\n])\s*(?:[0-9$,]+\s*)?s(?P<sep>[^\sA-Za-z0-9\\])(?:\\.|(?!(?P=sep)).)*(?P=sep)(?:\\.|(?!(?P=sep)).)*(?P=sep)[A-Za-z0-9]*[wW]\s+([^\s;\n]+)")
_SED_SUBST_E_RE = re.compile(r"(?:^|[;\n])\s*(?:[0-9$,]+\s*)?s(?P<sep>[^\sA-Za-z0-9\\])(?:\\.|(?!(?P=sep)).)*(?P=sep)(?:\\.|(?!(?P=sep)).)*(?P=sep)[A-Za-z0-9]*e\b")
_SED_BARE_E_CMD_RE = re.compile(r"(?:^|[;\n])\s*(?:[0-9$,/\\.+*-]+\s*)?e(?:\s|$|[;\n])")

_CHMOD_ADD_WRITE_RE = re.compile(r"(?:^|,)[ugoa]*\+[rwxXst]*w[rwxXst]*(?:,|$)")
_CHMOD_SET_WRITE_RE = re.compile(r"(?:^|,)[ugoa]*=[rwxXst]*w[rwxXst]*(?:,|$)")
_CHMOD_OCTAL_RE = re.compile(r"^[0-7]{3,4}$")


def _basename(raw: str) -> str:
    norm = raw.replace("\\", "/").rstrip("/")
    idx = norm.rfind("/")
    return norm[idx + 1 :] if idx >= 0 else norm


def _join_dir_entry(dest_dir: str, src_path: str) -> str:
    base = _basename(src_path)
    if not base or base in (".", ".."):
        return dest_dir
    clean_dir = dest_dir.rstrip("/")
    return f"{clean_dir}/{base}" if clean_dir else f"/{base}"


def _resolve_local_path(raw: str, cwd: Optional[str]) -> str:
    cleaned = raw.strip().strip("'\"")
    if not cleaned:
        return ""
    exp = os.path.expanduser(cleaned)
    if os.path.isabs(exp):
        return os.path.normpath(exp)
    if cwd:
        return os.path.normpath(os.path.join(cwd, exp))
    return os.path.normpath(exp)


def _is_existing_dir(raw: str, cwd: Optional[str]) -> bool:
    if raw.endswith(("/", "\\")):
        return True
    try:
        return os.path.isdir(_resolve_local_path(raw, cwd))
    except OSError:
        return False


def _is_remote_rsync_spec(raw: str) -> bool:
    if "::" in raw:
        return True
    if ":" not in raw:
        return False
    if raw.startswith(("/", "./", "../", "~")):
        return False
    colon_idx = raw.index(":")
    slash_idx = raw.find("/")
    return slash_idx == -1 or colon_idx < slash_idx


def _parse_dest_operands(
    operands: Sequence[str],
    target_dir: Optional[str],
    no_target_dir: bool,
    cwd: Optional[str],
) -> Tuple[List[str], List[str]]:
    """Return `(sources, resolved_destinations)` for `mv`/`cp`/`install`/`ln`."""
    if target_dir is not None:
        srcs = list(operands)
        dests = [target_dir]
        for s in srcs:
            dests.append(_join_dir_entry(target_dir, s))
        return srcs, dests

    if not operands:
        return [], []
    if len(operands) == 1:
        return list(operands), []

    srcs = list(operands[:-1])
    dst = operands[-1]
    if no_target_dir:
        return srcs, [dst]

    if len(srcs) > 1 or _is_existing_dir(dst, cwd):
        dests = [dst]
        for s in srcs:
            dests.append(_join_dir_entry(dst, s))
        return srcs, dests
    return srcs, [dst]


def _extract_rm(argv: Sequence[str]) -> Dict[str, Any]:
    targets: List[str] = []
    after_dd = False
    for tok in argv[1:]:
        if after_dd:
            targets.append(tok)
            continue
        if tok == "--":
            after_dd = True
            continue
        if tok.startswith("-") and len(tok) > 1:
            continue
        targets.append(tok)
    return {"readonly_passthrough": not targets, "write_targets": [], "delete_targets": targets, "dir_prefix_targets": [], "archive_violations": [], "deny_reason": None}


def _extract_mv_cp(argv: Sequence[str], *, is_mv: bool, cwd: Optional[str]) -> Dict[str, Any]:
    target_dir: Optional[str] = None
    no_target_dir = False
    operands: List[str] = []
    after_dd = False
    val_short = frozenset({"-t", "-S"})
    val_long = frozenset({"--target-directory", "--suffix"})
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "-t" or tok == "--target-directory":
            if i + 1 < n:
                target_dir = argv[i + 1]
                i += 2
                continue
        elif tok.startswith("--target-directory="):
            target_dir = tok.split("=", 1)[1]
            i += 1
            continue
        elif tok.startswith("-t") and len(tok) > 2:
            target_dir = tok[2:]
            i += 1
            continue
        elif tok in ("-T", "--no-target-directory"):
            no_target_dir = True
            i += 1
            continue
        elif tok in val_short or tok in val_long:
            i += 2
            continue
        elif tok.startswith("-") and len(tok) > 1:
            i += 1
            continue
        else:
            operands.append(tok)
            i += 1

    srcs, dests = _parse_dest_operands(operands, target_dir, no_target_dir, cwd)
    del_targets = srcs if is_mv else []
    return {
        "readonly_passthrough": not dests and not del_targets,
        "write_targets": dests,
        "delete_targets": del_targets,
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def _extract_install(argv: Sequence[str], *, cwd: Optional[str]) -> Dict[str, Any]:
    is_dir_mode = False
    target_dir: Optional[str] = None
    no_target_dir = False
    operands: List[str] = []
    after_dd = False
    val_opts = frozenset({"-m", "-o", "-g", "-S", "--mode", "--owner", "--group", "--suffix", "-Z"})
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in ("-d", "--directory"):
            is_dir_mode = True
            i += 1
            continue
        if tok in ("-t", "--target-directory"):
            if i + 1 < n:
                target_dir = argv[i + 1]
                i += 2
                continue
        elif tok.startswith("--target-directory="):
            target_dir = tok.split("=", 1)[1]
            i += 1
            continue
        elif tok in ("-T", "--no-target-directory"):
            no_target_dir = True
            i += 1
            continue
        elif tok in val_opts:
            i += 2
            continue
        elif tok.startswith("--"):
            i += 1
            continue
        elif tok.startswith("-") and len(tok) > 1:
            if "d" in tok[1:]:
                is_dir_mode = True
            i += 1
            continue
        else:
            operands.append(tok)
            i += 1

    if is_dir_mode:
        return {
            "readonly_passthrough": not operands,
            "write_targets": operands,
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }
    _, dests = _parse_dest_operands(operands, target_dir, no_target_dir, cwd)
    return {
        "readonly_passthrough": not dests,
        "write_targets": dests,
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def _extract_ln(argv: Sequence[str], *, cwd: Optional[str]) -> Dict[str, Any]:
    target_dir: Optional[str] = None
    no_target_dir = False
    operands: List[str] = []
    after_dd = False
    val_opts = frozenset({"-S", "--suffix"})
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in ("-t", "--target-directory"):
            if i + 1 < n:
                target_dir = argv[i + 1]
                i += 2
                continue
        elif tok.startswith("--target-directory="):
            target_dir = tok.split("=", 1)[1]
            i += 1
            continue
        elif tok.startswith("-t") and len(tok) > 2:
            target_dir = tok[2:]
            i += 1
            continue
        elif tok in ("-T", "--no-target-directory"):
            no_target_dir = True
            i += 1
            continue
        elif tok in val_opts:
            i += 2
            continue
        elif tok.startswith("-") and len(tok) > 1:
            i += 1
            continue
        else:
            operands.append(tok)
            i += 1

    if target_dir is None and len(operands) == 1:
        base = _basename(operands[0])
        dests = [base] if base else []
    else:
        _, dests = _parse_dest_operands(operands, target_dir, no_target_dir, cwd)
    return {
        "readonly_passthrough": not dests,
        "write_targets": dests,
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def _extract_truncate(argv: Sequence[str]) -> Dict[str, Any]:
    operands: List[str] = []
    after_dd = False
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in ("-s", "--size", "-r", "--reference"):
            i += 2
            continue
        if tok.startswith(("--size=", "--reference=")):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            # Handle combined short options like -s0 or -cs 0
            flags = tok[1:]
            if flags[-1] in ("s", "r") and not any(ch in flags[:-1] for ch in ("s", "r")):
                i += 2
                continue
            i += 1
            continue
        operands.append(tok)
        i += 1

    return {
        "readonly_passthrough": not operands,
        "write_targets": operands,
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def _extract_dd(argv: Sequence[str]) -> Dict[str, Any]:
    write_targets: List[str] = []
    for tok in argv[1:]:
        if tok.startswith("of=") and len(tok) > 3:
            write_targets.append(tok[3:])
    return {
        "readonly_passthrough": not write_targets,
        "write_targets": write_targets,
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def _extract_tee(argv: Sequence[str]) -> Dict[str, Any]:
    targets: List[str] = []
    after_dd = False
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            if tok != "-":
                targets.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "--output-error":
            i += 2
            continue
        if tok.startswith("-") and len(tok) > 1:
            i += 1
            continue
        if tok != "-":
            targets.append(tok)
        i += 1
    return {
        "readonly_passthrough": not targets,
        "write_targets": targets,
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def _extract_sed(
    argv: Sequence[str],
    *,
    is_protected_fn: Optional[Callable[[str], bool]] = None,
) -> Dict[str, Any]:
    in_place = False
    backup_suffix = ""
    scripts: List[str] = []
    has_script_flag = False
    operands: List[str] = []
    after_dd = False
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "--in-place":
            in_place = True
            i += 1
            continue
        if tok.startswith("--in-place="):
            in_place = True
            backup_suffix = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in ("-e", "--expression"):
            has_script_flag = True
            if i + 1 < n:
                scripts.append(argv[i + 1])
                i += 2
                continue
        if tok.startswith("--expression="):
            has_script_flag = True
            scripts.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in ("-f", "--file"):
            has_script_flag = True
            i += 2
            continue
        if tok.startswith("--file="):
            has_script_flag = True
            i += 1
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            flags = tok[1:]
            # The first argument-taking option consumes the tail. Letters
            # within an attached expression or filename are not more options.
            value_flag = next((flag for flag in flags if flag in "ief"), None)
            if value_flag == "i":
                in_place = True
                idx_i = flags.index("i")
                tail = flags[idx_i + 1 :]
                if tail:
                    backup_suffix = tail
                elif i + 1 < n and argv[i + 1] == "":
                    # BSD `sed -i '' ...` empty backup suffix argument
                    i += 2
                    continue
                elif i + 1 < n and argv[i + 1].startswith(".") and len(argv[i + 1]) <= 8 and "/" not in argv[i + 1]:
                    # BSD `sed -i .bak ...`
                    backup_suffix = argv[i + 1]
                    i += 2
                    continue
                i += 1
                continue
            if value_flag == "e":
                has_script_flag = True
                idx_e = flags.index("e")
                tail = flags[idx_e + 1 :]
                if tail:
                    scripts.append(tail)
                    i += 1
                else:
                    if i + 1 < n:
                        scripts.append(argv[i + 1])
                    i += 2
                continue
            if value_flag == "f":
                has_script_flag = True
                idx_f = flags.index("f")
                i += 1 if flags[idx_f + 1 :] else 2
                continue
            i += 1
            continue
        operands.append(tok)
        i += 1

    if not has_script_flag and operands:
        scripts.append(operands[0])
        file_operands = operands[1:]
    else:
        file_operands = operands

    write_targets: List[str] = []
    if in_place:
        for f_op in file_operands:
            write_targets.append(f_op)
            if backup_suffix:
                write_targets.append(f_op + backup_suffix)

    has_execute_flag = False
    for sc in scripts:
        for m in _SED_W_CMD_RE.finditer(sc):
            tgt = m.group(1).strip().strip("'\"")
            if tgt:
                write_targets.append(tgt)
        for m in _SED_SUBST_W_RE.finditer(sc):
            tgt = m.group(2).strip().strip("'\"")
            if tgt:
                write_targets.append(tgt)
        if _SED_SUBST_E_RE.search(sc) or _SED_BARE_E_CMD_RE.search(sc):
            has_execute_flag = True

    deny_reason: Optional[str] = None
    if has_execute_flag:
        check_cands = list(dict.fromkeys(file_operands + write_targets))
        if is_protected_fn is not None and any(is_protected_fn(c) for c in check_cands):
            deny_reason = (
                "[G6:PROTECTED_CONSTITUTION_LOCKED] sed execute flag (`e`) on protected target is blocked."
            )
        elif in_place:
            deny_reason = (
                "[G6:PROTECTED_CONSTITUTION_LOCKED] sed execute flag (`e`) with in-place edit is blocked."
            )

    readonly_pass = (not in_place) and (not write_targets) and (deny_reason is None)
    return {
        "readonly_passthrough": readonly_pass,
        "write_targets": list(dict.fromkeys(write_targets)),
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": deny_reason,
    }


def _extract_rsync(argv: Sequence[str], *, cwd: Optional[str]) -> Dict[str, Any]:
    dry_run = False
    remove_source = False
    has_delete = False
    operands: List[str] = []
    after_dd = False
    val_opts = frozenset(
        {
            "-e", "--rsh", "--exclude", "--include", "--filter", "--files-from",
            "--exclude-from", "--include-from", "--log-file", "--backup-dir",
            "--compare-dest", "--copy-dest", "--link-dest", "--temp-dir", "-T",
            "--bwlimit", "--chmod", "--chown", "--out-format", "--port",
            "--password-file", "--timeout", "--contimeout", "--address",
            "--sockopts", "--iconv", "--suffix", "--max-size", "--min-size",
            "--modify-window", "--block-size", "-B", "--info", "--debug",
        }
    )
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in ("-n", "--dry-run", "--list-only"):
            dry_run = True
            i += 1
            continue
        if tok == "--remove-source-files":
            remove_source = True
            i += 1
            continue
        if tok == "--delete" or tok.startswith("--delete-"):
            has_delete = True
            i += 1
            continue
        if tok in val_opts:
            i += 2
            continue
        if tok.startswith("--"):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            if "n" in tok[1:]:
                dry_run = True
            if tok[1:].endswith("e") and len(tok) == 2:
                i += 2
                continue
            i += 1
            continue
        operands.append(tok)
        i += 1

    if dry_run or len(operands) < 2:
        return {
            "readonly_passthrough": True,
            "write_targets": [],
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }

    srcs = operands[:-1]
    dest = operands[-1]
    write_targets: List[str] = []
    delete_targets: List[str] = []
    dir_prefix_targets: List[str] = []

    if not _is_remote_rsync_spec(dest):
        write_targets.append(dest)
        if len(srcs) > 1 or _is_existing_dir(dest, cwd):
            for s in srcs:
                if not s.endswith("/"):
                    write_targets.append(_join_dir_entry(dest, s))
        if has_delete:
            dir_prefix_targets.append(dest)

    if remove_source:
        for s in srcs:
            if not _is_remote_rsync_spec(s):
                delete_targets.append(s)

    return {
        "readonly_passthrough": not write_targets and not delete_targets and not dir_prefix_targets,
        "write_targets": list(dict.fromkeys(write_targets)),
        "delete_targets": list(dict.fromkeys(delete_targets)),
        "dir_prefix_targets": list(dict.fromkeys(dir_prefix_targets)),
        "archive_violations": [],
        "deny_reason": None,
    }


def _strip_patch_path(raw_path: str, strip_num: int) -> Optional[str]:
    clean = raw_path.strip().split("\t", 1)[0].strip()
    if not clean or clean == "/dev/null":
        return None
    clean = clean.replace("\\", "/")
    parts = [p for p in clean.split("/") if p and p != "."]
    if strip_num >= len(parts):
        return parts[-1] if parts else None
    return "/".join(parts[strip_num:])


def _parse_patch_file_targets(patch_file: str, base_dir: Optional[str], strip_num: int) -> List[str]:
    resolved = _resolve_local_path(patch_file, base_dir)
    if not os.path.isfile(resolved) or os.path.islink(resolved):
        return []
    try:
        with open(resolved, "rb") as fh:
            raw = fh.read(_MAX_PATCH_FILE_BYTES)
        text = raw.decode("utf-8", errors="replace")
    except OSError:
        return []

    targets: List[str] = []
    for line in text.splitlines():
        if line.startswith("+++ "):
            rel = _strip_patch_path(line[4:], strip_num)
            if rel:
                if base_dir:
                    targets.append(os.path.normpath(os.path.join(base_dir, rel)))
                else:
                    targets.append(rel)
    return list(dict.fromkeys(targets))


def _extract_patch(argv: Sequence[str], *, cwd: Optional[str]) -> Dict[str, Any]:
    dry_run = False
    base_dir_opt: Optional[str] = None
    input_patch: Optional[str] = None
    out_files: List[str] = []
    strip_num = 0
    operands: List[str] = []
    after_dd = False
    val_skip = frozenset({"-B", "-Y", "-z", "-D", "-F", "-g", "-V", "--prefix", "--basename-prefix", "--suffix", "--ifdef", "--fuzz", "--get", "--version-control"})
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok in ("--dry-run", "-C", "--check"):
            dry_run = True
            i += 1
            continue
        if tok in ("-d", "--directory"):
            if i + 1 < n:
                base_dir_opt = argv[i + 1]
                i += 2
                continue
        if tok.startswith("--directory="):
            base_dir_opt = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in ("-i", "--input"):
            if i + 1 < n:
                input_patch = argv[i + 1]
                i += 2
                continue
        if tok.startswith("--input="):
            input_patch = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in ("-o", "--output", "-r", "--reject-file"):
            if i + 1 < n:
                out_files.append(argv[i + 1])
                i += 2
                continue
        if tok.startswith(("--output=", "--reject-file=")):
            out_files.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok == "-p":
            if i + 1 < n and argv[i + 1].isdigit():
                strip_num = int(argv[i + 1])
                i += 2
                continue
        if tok.startswith("-p") and tok[2:].isdigit():
            strip_num = int(tok[2:])
            i += 1
            continue
        if tok.startswith("--strip=") and tok.split("=", 1)[1].isdigit():
            strip_num = int(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in val_skip:
            i += 2
            continue
        if tok.startswith("-") and len(tok) > 1:
            if "C" in tok[1:] and not tok.startswith("--"):
                dry_run = True
            i += 1
            continue
        operands.append(tok)
        i += 1

    if dry_run:
        return {
            "readonly_passthrough": True,
            "write_targets": [],
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }

    eff_base = _resolve_local_path(base_dir_opt, cwd) if base_dir_opt else cwd
    write_targets: List[str] = []
    dir_prefix_targets: List[str] = []

    for of in out_files:
        if of != "-":
            write_targets.append(os.path.normpath(os.path.join(eff_base, of)) if eff_base and not os.path.isabs(of) else of)

    if operands:
        tgt_op = operands[0]
        write_targets.append(os.path.normpath(os.path.join(eff_base, tgt_op)) if eff_base and not os.path.isabs(tgt_op) else tgt_op)
        if input_patch is None and len(operands) >= 2:
            input_patch = operands[1]

    if input_patch is not None and input_patch != "-":
        parsed_targets = _parse_patch_file_targets(input_patch, eff_base, strip_num)
        write_targets.extend(parsed_targets)
        if not parsed_targets and not operands:
            dir_prefix_targets.append(eff_base or ".")
    elif not operands:
        # Stdin patch -> apply directory-prefix intersection against -d or CWD (os.walk == 0)
        dir_prefix_targets.append(eff_base or ".")

    return {
        "readonly_passthrough": False,
        "write_targets": list(dict.fromkeys(write_targets)),
        "delete_targets": [],
        "dir_prefix_targets": list(dict.fromkeys(dir_prefix_targets)),
        "archive_violations": [],
        "deny_reason": None,
    }


def _is_zipslip_member_name(name: str) -> bool:
    norm = name.replace("\\", "/")
    if norm.startswith("/"):
        return True
    parts = [p for p in norm.split("/") if p]
    return any(p == ".." for p in parts)


def _inspect_tar_archive(archive_path: str, target_dir: str) -> Tuple[List[str], List[str]]:
    """Lazy-inspect tar archive members for Zip-Slip/symlink traversal and target paths."""
    if not os.path.isfile(archive_path):
        return [], []
    import tarfile

    write_targets: List[str] = []
    violations: List[str] = []
    try:
        with tarfile.open(archive_path, mode="r:*") as tf:
            for idx, member in enumerate(tf.getmembers()):
                if idx >= _MAX_ARCHIVE_MEMBERS:
                    break
                mname = member.name
                if _is_zipslip_member_name(mname):
                    violations.append(f"tar traversal member {mname!r}")
                    continue
                joined = os.path.normpath(os.path.join(target_dir, mname))
                write_targets.append(joined)
                if member.issym() or member.islnk():
                    lname = member.linkname
                    if lname.startswith("/") or ".." in [p for p in lname.replace("\\", "/").split("/") if p]:
                        # Check if link target escapes target_dir
                        if lname.startswith("/"):
                            violations.append(f"tar absolute link {mname!r} -> {lname!r}")
                        else:
                            link_base = os.path.dirname(joined)
                            resolved_link = os.path.normpath(os.path.join(link_base, lname))
                            tdir_norm = os.path.normpath(target_dir)
                            if not (resolved_link == tdir_norm or resolved_link.startswith(tdir_norm + os.sep)):
                                violations.append(f"tar escaping link {mname!r} -> {lname!r}")
    except (OSError, tarfile.TarError):
        pass
    return write_targets, violations


def _extract_tar(argv: Sequence[str], *, cwd: Optional[str]) -> Dict[str, Any]:
    mode_list_diff = False
    mode_stdout = False
    mode_create = False
    mode_extract = False
    archive_file: Optional[str] = None
    target_dir_opt: Optional[str] = None
    i = 1
    n = len(argv)

    # Support BSD bundled first option token without leading '-' (e.g. `tar xzf foo.tar.gz`)
    if n >= 2 and not argv[1].startswith("-") and argv[1].isalpha():
        bundled = argv[1]
        if any(c in bundled for c in ("t", "d")):
            mode_list_diff = True
        if "O" in bundled:
            mode_stdout = True
        if any(c in bundled for c in ("c", "r", "u")):
            mode_create = True
        if "x" in bundled:
            mode_extract = True
        i = 2
        if "f" in bundled and i < n:
            archive_file = argv[i]
            i += 1
        if "C" in bundled and i < n:
            target_dir_opt = argv[i]
            i += 1

    while i < n:
        tok = argv[i]
        if tok == "--":
            break
        if tok in ("-t", "--list", "-d", "--diff", "--compare"):
            mode_list_diff = True
            i += 1
            continue
        if tok in ("-O", "--to-stdout"):
            mode_stdout = True
            i += 1
            continue
        if tok in ("-c", "--create", "-r", "--append", "-u", "--update"):
            mode_create = True
            i += 1
            continue
        if tok in ("-x", "--extract", "--get"):
            mode_extract = True
            i += 1
            continue
        if tok in ("-f", "--file"):
            if i + 1 < n:
                archive_file = argv[i + 1]
                i += 2
                continue
        if tok.startswith("--file="):
            archive_file = tok.split("=", 1)[1]
            i += 1
            continue
        if tok in ("-C", "--directory"):
            if i + 1 < n:
                target_dir_opt = argv[i + 1]
                i += 2
                continue
        if tok.startswith("--directory="):
            target_dir_opt = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            flags = tok[1:]
            if any(c in flags for c in ("t", "d")):
                mode_list_diff = True
            if "O" in flags:
                mode_stdout = True
            if any(c in flags for c in ("c", "r", "u")):
                mode_create = True
            if "x" in flags:
                mode_extract = True
            if "f" in flags:
                idx_f = flags.index("f")
                tail = flags[idx_f + 1 :]
                if tail:
                    archive_file = tail
                    i += 1
                elif i + 1 < n:
                    archive_file = argv[i + 1]
                    i += 2
                else:
                    i += 1
                continue
            if "C" in flags:
                idx_c = flags.index("C")
                tail = flags[idx_c + 1 :]
                if tail:
                    target_dir_opt = tail
                    i += 1
                elif i + 1 < n:
                    target_dir_opt = argv[i + 1]
                    i += 2
                else:
                    i += 1
                continue
            i += 1
            continue
        i += 1

    if mode_list_diff or mode_stdout:
        return {
            "readonly_passthrough": True,
            "write_targets": [],
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }

    if mode_create and not mode_extract:
        if archive_file and archive_file != "-":
            return {
                "readonly_passthrough": False,
                "write_targets": [archive_file],
                "delete_targets": [],
                "dir_prefix_targets": [],
                "archive_violations": [],
                "deny_reason": None,
            }
        return {
            "readonly_passthrough": True,
            "write_targets": [],
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }

    if mode_extract:
        eff_dir = _resolve_local_path(target_dir_opt, cwd) if target_dir_opt else (cwd or os.getcwd())
        write_targets: List[str] = []
        violations: List[str] = []
        if archive_file and archive_file != "-":
            resolved_arc = _resolve_local_path(archive_file, cwd)
            m_targets, m_viols = _inspect_tar_archive(resolved_arc, eff_dir)
            write_targets.extend(m_targets)
            violations.extend(m_viols)
        return {
            "readonly_passthrough": False,
            "write_targets": list(dict.fromkeys(write_targets)),
            "delete_targets": [],
            "dir_prefix_targets": [eff_dir],
            "archive_violations": violations,
            "deny_reason": None,
        }

    return {
        "readonly_passthrough": True,
        "write_targets": [],
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def _inspect_zip_archive(archive_path: str, target_dir: str, *, junk_paths: bool = False) -> Tuple[List[str], List[str]]:
    """Lazy-inspect zip archive members for Zip-Slip traversal and target paths."""
    cand = archive_path
    if not os.path.isfile(cand) and os.path.isfile(cand + ".zip"):
        cand = cand + ".zip"
    if not os.path.isfile(cand):
        return [], []
    import zipfile

    write_targets: List[str] = []
    violations: List[str] = []
    try:
        with zipfile.ZipFile(cand, "r") as zf:
            for idx, name in enumerate(zf.namelist()):
                if idx >= _MAX_ARCHIVE_MEMBERS:
                    break
                if _is_zipslip_member_name(name):
                    violations.append(f"zip traversal member {name!r}")
                    continue
                rel = _basename(name) if junk_paths else name
                if rel:
                    write_targets.append(os.path.normpath(os.path.join(target_dir, rel)))
    except (OSError, zipfile.BadZipFile):
        pass
    return write_targets, violations


def _extract_unzip(argv: Sequence[str], *, cwd: Optional[str]) -> Dict[str, Any]:
    readonly_flags = frozenset({"l", "t", "v", "p", "c", "Z"})
    is_readonly = False
    junk_paths = False
    target_dir_opt: Optional[str] = None
    operands: List[str] = []
    after_dd = False
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "-d":
            if i + 1 < n:
                target_dir_opt = argv[i + 1]
                i += 2
                continue
        if tok.startswith("-d") and len(tok) > 2:
            target_dir_opt = tok[2:]
            i += 1
            continue
        if tok == "-P":
            i += 2
            continue
        if tok == "-x":
            # Remaining tokens are exclusion patterns, stop collecting operands
            break
        if tok.startswith("-") and len(tok) > 1:
            flags = tok[1:]
            if any(c in readonly_flags for c in flags):
                is_readonly = True
            if "j" in flags:
                junk_paths = True
            i += 1
            continue
        operands.append(tok)
        i += 1

    if is_readonly or not operands:
        return {
            "readonly_passthrough": True,
            "write_targets": [],
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }

    eff_dir = _resolve_local_path(target_dir_opt, cwd) if target_dir_opt else (cwd or os.getcwd())
    resolved_arc = _resolve_local_path(operands[0], cwd)
    m_targets, m_viols = _inspect_zip_archive(resolved_arc, eff_dir, junk_paths=junk_paths)
    return {
        "readonly_passthrough": False,
        "write_targets": list(dict.fromkeys(m_targets)),
        "delete_targets": [],
        "dir_prefix_targets": [eff_dir],
        "archive_violations": m_viols,
        "deny_reason": None,
    }


def _chmod_mode_adds_write(mode_spec: str) -> bool:
    s = mode_spec.strip()
    if _CHMOD_OCTAL_RE.match(s):
        return (int(s, 8) & 0o222) != 0
    return bool(_CHMOD_ADD_WRITE_RE.search(s) or _CHMOD_SET_WRITE_RE.search(s))


def _extract_chmod(argv: Sequence[str]) -> Dict[str, Any]:
    operands: List[str] = []
    after_dd = False
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if after_dd:
            operands.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok == "--reference":
            i += 2
            continue
        if tok.startswith("--reference="):
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            # Be careful: `chmod -w file` removes write (not adding write)
            if not operands and re.match(r"^[+-][rwxXst]+$", tok):
                operands.append(tok)
            i += 1
            continue
        operands.append(tok)
        i += 1

    if len(operands) < 2:
        return {
            "readonly_passthrough": True,
            "write_targets": [],
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }

    mode_spec = operands[0]
    targets = operands[1:]
    if _chmod_mode_adds_write(mode_spec):
        return {
            "readonly_passthrough": False,
            "write_targets": targets,
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }
    return {
        "readonly_passthrough": True,
        "write_targets": [],
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def extract_write_targets(
    argv: Sequence[str],
    *,
    cwd: Optional[str] = None,
    is_protected_fn: Optional[Callable[[str], bool]] = None,
) -> Dict[str, Any]:
    """Extract exact write/delete/dir-prefix targets for any of the 13 write utilities or `chmod`."""
    if not argv:
        return {
            "readonly_passthrough": True,
            "write_targets": [],
            "delete_targets": [],
            "dir_prefix_targets": [],
            "archive_violations": [],
            "deny_reason": None,
        }
    exe = _basename(argv[0]).lower()
    if exe == "rm":
        return _extract_rm(argv)
    if exe == "mv":
        return _extract_mv_cp(argv, is_mv=True, cwd=cwd)
    if exe == "cp":
        return _extract_mv_cp(argv, is_mv=False, cwd=cwd)
    if exe == "install":
        return _extract_install(argv, cwd=cwd)
    if exe == "ln":
        return _extract_ln(argv, cwd=cwd)
    if exe == "truncate":
        return _extract_truncate(argv)
    if exe == "dd":
        return _extract_dd(argv)
    if exe == "tee":
        return _extract_tee(argv)
    if exe == "sed":
        return _extract_sed(argv, is_protected_fn=is_protected_fn)
    if exe == "rsync":
        return _extract_rsync(argv, cwd=cwd)
    if exe == "patch":
        return _extract_patch(argv, cwd=cwd)
    if exe == "tar":
        return _extract_tar(argv, cwd=cwd)
    if exe == "unzip":
        return _extract_unzip(argv, cwd=cwd)
    if exe == "chmod":
        return _extract_chmod(argv)
    return {
        "readonly_passthrough": True,
        "write_targets": [],
        "delete_targets": [],
        "dir_prefix_targets": [],
        "archive_violations": [],
        "deny_reason": None,
    }


def find_dir_prefix_protected_hits(
    dir_targets: Sequence[str],
    *,
    cwd: Optional[str],
    custom_policy: Optional[Mapping[str, Any]] = None,
    is_protected_fn: Optional[Callable[[str], bool]] = None,
) -> List[str]:
    """Pure normalized prefix intersection (os.walk == 0) between extraction/sync dirs and protected paths."""
    if not dir_targets:
        return []
    cwd_norm = os.path.normpath(os.path.abspath(cwd)).replace("\\", "/").lower() if cwd else None
    cwd_real = os.path.realpath(cwd).replace("\\", "/").lower() if cwd else None

    protected_anchors: List[str] = []
    if custom_policy is not None:
        for p in custom_policy.get("exact_paths") or ():
            if isinstance(p, str) and p:
                protected_anchors.append(p.lower().rstrip("/"))
        for p in custom_policy.get("self_paths") or ():
            if isinstance(p, str) and p:
                protected_anchors.append(p.lower().rstrip("/"))
        for p in custom_policy.get("self_dirs") or ():
            if isinstance(p, str) and p:
                protected_anchors.append(p.lower().rstrip("/"))

    hits: List[str] = []
    for raw_d in dir_targets:
        if is_protected_fn is not None and is_protected_fn(raw_d):
            hits.append(raw_d)
            continue
        resolved = _resolve_local_path(raw_d, cwd).replace("\\", "/").lower().rstrip("/")
        real_d = os.path.realpath(resolved).replace("\\", "/").lower().rstrip("/")
        dir_forms = {resolved, real_d}
        if cwd_norm is not None:
            if resolved == cwd_norm:
                dir_forms.add(".")
            elif resolved.startswith(cwd_norm + "/"):
                dir_forms.add(resolved[len(cwd_norm) + 1 :])
        if cwd_real is not None:
            if real_d == cwd_real:
                dir_forms.add(".")
            elif real_d.startswith(cwd_real + "/"):
                dir_forms.add(real_d[len(cwd_real) + 1 :])

        for anchor in protected_anchors:
            if not anchor:
                continue
            for df in dir_forms:
                if df == "." and not anchor.startswith("/") and not anchor.startswith("../"):
                    hits.append(anchor)
                    break
                if anchor == df or anchor.startswith(df + "/") or df.startswith(anchor + "/"):
                    hits.append(anchor)
                    break
            else:
                continue
            break

    return list(dict.fromkeys(hits))
