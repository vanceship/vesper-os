#!/usr/bin/env python3
"""Lazy-loaded G3 recursive deletion tiering & escape prevention (`03_guards/_redline_g3.py`).

Pure-stdlib sibling module loaded on demand by `03_guards/redline_guard.py` /
`03_guards/_redline_ast.py` ONLY when a recursive deletion (`rm -r`/`-R`/`--recursive`
or `shutil.rmtree(...)`) is encountered.

Top-level imports are strictly restricted to `os`, `posixpath`, and `stat` so
non-recursive commands incur 0.0 ms overhead.
"""

from __future__ import annotations

import os
import posixpath
import stat

DEFAULT_SCRATCH_ROOTS = ("/tmp", "/var/tmp", "/private/tmp")
MAX_DESCENDANT_ENTRIES = 500

_CRITICAL_TOP_DIRS = frozenset(
    {
        "/",
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/home",
        "/Users",
        "/private",
        "/private/etc",
        "/var",
        "/opt",
        "/root",
        "/boot",
        "/dev",
        "/proc",
        "/sys",
        "/lib",
        "/lib64",
        "/Library",
        "/Applications",
    }
)

_UNSAFE_SYNTAX_CHARS = ("*", "?", "[", "]", "$", "`", "~", "\x00", "\\")

# Overridable hooks for deterministic cross-platform unit testing.
_MOUNTINFO_PATH = "/proc/self/mountinfo"
_IS_LINUX_OVERRIDE = None


def _is_linux_runtime() -> bool:
    if _IS_LINUX_OVERRIDE is not None:
        return bool(_IS_LINUX_OVERRIDE)
    uname = getattr(os, "uname", None)
    if uname is None:
        return False
    try:
        return uname().sysname == "Linux"
    except OSError:
        return False


def _unescape_mountinfo_path(raw: str) -> str:
    return (
        raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _read_linux_mountpoints():
    """Read Linux `/proc/self/mountinfo` mountpoint paths. Fail-closed on error."""
    try:
        with open(_MOUNTINFO_PATH, "r", encoding="utf-8", errors="strict") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return False, ()

    mountpoints = []
    seen = set()
    for line in lines:
        if not line.strip():
            continue
        fields = line.split(" ")
        if len(fields) < 5:
            continue
        mp_raw = _unescape_mountinfo_path(fields[4])
        if not mp_raw.startswith("/"):
            continue
        mp_norm = posixpath.normpath(mp_raw)
        mp_real = os.path.realpath(mp_norm)
        for cand in (mp_norm, mp_real):
            if cand not in seen:
                seen.add(cand)
                mountpoints.append(cand)
    return True, tuple(mountpoints)


def _has_unsafe_target_syntax(raw_target: str) -> bool:
    if not isinstance(raw_target, str):
        return True
    if not raw_target or not raw_target.strip():
        return True
    if raw_target != raw_target.strip():
        # Leading/trailing whitespace in a literal path is suspicious; fail closed.
        return True
    for ch in _UNSAFE_SYNTAX_CHARS:
        if ch in raw_target:
            return True
    parts = raw_target.split("/")
    if ".." in parts:
        return True
    return False


def _is_strictly_inside(parent_abs: str, child_abs: str) -> bool:
    """Return True iff `child_abs` is strictly at least one path component inside `parent_abs`."""
    if not parent_abs or not child_abs:
        return False
    p = posixpath.normpath(parent_abs)
    c = posixpath.normpath(child_abs)
    if p == c:
        return False
    try:
        common = os.path.commonpath([p, c])
    except ValueError:
        return False
    return common == p


def _is_same_or_inside(parent_abs: str, child_abs: str) -> bool:
    if not parent_abs or not child_abs:
        return False
    p = posixpath.normpath(parent_abs)
    c = posixpath.normpath(child_abs)
    if p == c:
        return True
    try:
        common = os.path.commonpath([p, c])
    except ValueError:
        return False
    return common == p


def _resolve_allowed_roots(extra_scratch_roots, cwd):
    """Return deduplicated `(orig_norm, real_root, st_dev)` tuples for eligible scratch roots."""
    raw_roots = list(DEFAULT_SCRATCH_ROOTS)
    if extra_scratch_roots:
        for item in extra_scratch_roots:
            if not isinstance(item, str) or _has_unsafe_target_syntax(item):
                continue
            if posixpath.isabs(item):
                cand = posixpath.normpath(item)
            elif cwd and posixpath.isabs(cwd):
                cand = posixpath.normpath(posixpath.join(cwd, item))
            else:
                continue
            if cand in _CRITICAL_TOP_DIRS:
                continue
            raw_roots.append(cand)

    home_raw = os.path.expanduser("~")
    home_real = os.path.realpath(home_raw) if home_raw and home_raw != "~" else None

    roots = []
    seen = set()
    for raw_r in raw_roots:
        orig_norm = posixpath.normpath(raw_r)
        if orig_norm in _CRITICAL_TOP_DIRS:
            continue
        real_r = os.path.realpath(orig_norm)
        if real_r in _CRITICAL_TOP_DIRS:
            continue
        if home_real is not None and real_r == home_real:
            continue
        try:
            st = os.stat(real_r)
        except OSError:
            continue
        if not stat.S_ISDIR(st.st_mode):
            continue
        key = (orig_norm, real_r)
        if key in seen:
            continue
        seen.add(key)
        roots.append((orig_norm, real_r, st.st_dev))
    return roots


def _deny(detail: str):
    return "deny", f"[G3:DESTRUCTIVE_MUTATION_BLOCKED] {detail}"


def _check_configured_protected_descendants(real_target: str, lexical_abs: str, custom_policy):
    if not isinstance(custom_policy, dict):
        return None
    real_low = posixpath.normpath(real_target).lower()
    lex_low = posixpath.normpath(lexical_abs).lower()
    for bucket in ("exact_paths", "self_paths"):
        entries = custom_policy.get(bucket) or ()
        for entry in entries:
            if not isinstance(entry, str) or not entry.startswith("/"):
                continue
            cand = posixpath.normpath(entry).lower()
            if _is_same_or_inside(real_low, cand) or _is_same_or_inside(lex_low, cand):
                return cand
    return None


def classify_recursive_delete_target(
    raw_target: str,
    *,
    mode: str,
    cwd=None,
    is_protected_fn=None,
    is_critical_root_fn=None,
    scratch_roots=None,
    custom_policy=None,
    has_force: bool = False,
    no_preserve_root: bool = False,
    wrapped: bool = False,
):
    """Classify one recursive-delete target strictly: returns `('force_ask', reason)` or `('deny', reason)`."""
    if mode != "interactive":
        return _deny("Recursive deletion is strictly denied outside interactive mode.")
    if has_force:
        return _deny("Recursive deletion with -f/--force is strictly denied.")
    if no_preserve_root:
        return _deny("Recursive deletion with --no-preserve-root is strictly denied.")
    if wrapped:
        return _deny("Wrapped recursive deletion invocation is strictly denied.")
    if _has_unsafe_target_syntax(raw_target):
        return _deny(f"Recursive deletion target {raw_target!r} contains unsafe traversal, glob, or expansion syntax.")

    # Reject root/dot targets before normalizing.
    stripped = raw_target.rstrip("/")
    if not stripped or stripped in (".", ".."):
        return _deny(f"Recursive deletion of root or current directory {raw_target!r} is strictly denied.")

    if posixpath.isabs(stripped):
        abs_raw = stripped
    else:
        if not isinstance(cwd, str) or not cwd or not posixpath.isabs(cwd):
            return _deny(f"Relative recursive deletion target {raw_target!r} requires a known absolute cwd.")
        abs_raw = posixpath.join(cwd.rstrip("/") or "/", stripped)

    # Reject any '..' segment in combined path as well.
    raw_segs = [seg for seg in abs_raw.split("/") if seg]
    if not raw_segs or ".." in raw_segs:
        return _deny(f"Recursive deletion target {raw_target!r} contains disallowed path traversal.")

    # Strip only '.' segments without dereferencing symlinks.
    clean_segs = [seg for seg in raw_segs if seg != "."]
    if not clean_segs:
        return _deny(f"Recursive deletion of root path {raw_target!r} is strictly denied.")
    lexical_abs = "/" + "/".join(clean_segs)

    if lexical_abs in _CRITICAL_TOP_DIRS:
        return _deny(f"Recursive deletion of critical system directory {lexical_abs!r} is strictly denied.")

    if is_critical_root_fn is not None and (
        is_critical_root_fn(raw_target) or is_critical_root_fn(lexical_abs)
    ):
        return _deny(f"Recursive deletion of critical root path {raw_target!r} is strictly denied.")

    if is_protected_fn is not None and (
        is_protected_fn(raw_target) or is_protected_fn(lexical_abs)
    ):
        return _deny(f"Recursive deletion of protected path {raw_target!r} is strictly denied.")

    # Canonicalize target and match against eligible scratch roots via realpath + commonpath.
    real_target = os.path.realpath(lexical_abs)

    if real_target in _CRITICAL_TOP_DIRS:
        return _deny(f"Recursive deletion resolves to critical system directory {real_target!r}.")
    if is_critical_root_fn is not None and is_critical_root_fn(real_target):
        return _deny(f"Recursive deletion resolves to critical root path {real_target!r}.")
    if is_protected_fn is not None and is_protected_fn(real_target):
        return _deny(f"Recursive deletion resolves to protected path {real_target!r}.")

    # Block home directory or any ancestor of home directory.
    home_raw = os.path.expanduser("~")
    if home_raw and home_raw != "~":
        home_real = os.path.realpath(home_raw)
        if _is_same_or_inside(real_target, home_real):
            return _deny(f"Recursive deletion touches or contains home directory {home_real!r}.")

    # Block cwd / repo root or any ancestor of cwd.
    if isinstance(cwd, str) and cwd and posixpath.isabs(cwd):
        cwd_real = os.path.realpath(cwd)
        if _is_same_or_inside(real_target, cwd_real):
            return _deny(f"Recursive deletion touches or contains working directory {cwd_real!r}.")

    # Block $TMPDIR root itself if configured.
    env_tmpdir = os.environ.get("TMPDIR", "").strip()
    if env_tmpdir:
        tmpdir_real = os.path.realpath(env_tmpdir)
        if real_target == tmpdir_real:
            return _deny(f"Recursive deletion of TMPDIR root {tmpdir_real!r} is strictly denied.")

    allowed_roots = _resolve_allowed_roots(scratch_roots, cwd)
    for _orig_norm, real_root, _root_dev in allowed_roots:
        if real_target == real_root:
            return _deny(f"Recursive deletion of scratch root {real_target!r} itself is strictly denied.")

    matched_root = None
    matched_rel_segs = None

    for orig_norm, real_root, root_dev in allowed_roots:
        if not _is_strictly_inside(real_root, real_target):
            continue
        # Ensure lexical_abs is also strictly inside either orig_norm or real_root
        # (prevents symlinks outside scratch roots pointing into /tmp/sub).
        if _is_strictly_inside(orig_norm, lexical_abs):
            rel_tail = posixpath.relpath(lexical_abs, orig_norm)
        elif _is_strictly_inside(real_root, lexical_abs):
            rel_tail = posixpath.relpath(lexical_abs, real_root)
        else:
            continue
        rel_segs = [s for s in rel_tail.split("/") if s and s != "."]
        if not rel_segs or ".." in rel_segs:
            continue
        matched_root = (orig_norm, real_root, root_dev)
        matched_rel_segs = rel_segs
        break

    if matched_root is None or matched_rel_segs is None:
        return _deny(f"Recursive deletion target {raw_target!r} is outside allowed scratch subdirectories.")

    _orig_norm, real_root, root_dev = matched_root

    # Walk every path segment strictly below the matched root using os.lstat() (rejects any symlink
    # parent or symlink target, including trailing-slash symlinks).
    cur = real_root
    leaf_stat = None
    for idx, seg in enumerate(matched_rel_segs):
        cur = posixpath.join(cur, seg)
        try:
            lst = os.lstat(cur)
        except FileNotFoundError:
            leaf_stat = None
            break
        except OSError:
            return _deny(f"Unable to inspect path segment {cur!r} safely (fail-closed).")
        if stat.S_ISLNK(lst.st_mode):
            return _deny(f"Symlink component rejected at {cur!r} during recursive deletion check.")
        if idx == len(matched_rel_segs) - 1:
            leaf_stat = lst

    # Verify st_dev matches matched root's st_dev when target exists.
    if leaf_stat is not None and leaf_stat.st_dev != root_dev:
        return _deny(f"Cross-filesystem recursive deletion target {real_target!r} is strictly denied.")

    # Check configured protected paths strictly inside target (even if not currently present on disk).
    configured_hit = _check_configured_protected_descendants(real_target, lexical_abs, custom_policy)
    if configured_hit is not None:
        return _deny(
            f"Recursive deletion target {real_target!r} encompasses configured protected path {configured_hit!r}."
        )

    # On Linux, check /proc/self/mountinfo for any mountpoint at or strictly below target (fail-closed).
    if _is_linux_runtime():
        ok_mi, mountpoints = _read_linux_mountpoints()
        if not ok_mi:
            return _deny("Unable to read /proc/self/mountinfo on Linux (fail-closed).")
        for mp in mountpoints:
            if _is_same_or_inside(real_target, mp):
                return _deny(f"Recursive deletion target {real_target!r} traverses mountpoint {mp!r}.")

    # Bounded iterative directory inspection when target exists as a real directory:
    # reject protected descendants, cross-device submounts, unreadable dirs, or entries > cap.
    if leaf_stat is not None and stat.S_ISDIR(leaf_stat.st_mode):
        stack = [real_target]
        visited = 0
        while stack:
            cur_dir = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        visited += 1
                        if visited > MAX_DESCENDANT_ENTRIES:
                            return _deny(
                                f"Recursive deletion target {real_target!r} exceeds bounded inspection cap "
                                f"({MAX_DESCENDANT_ENTRIES} entries; fail-closed)."
                            )
                        entry_path = entry.path
                        if is_protected_fn is not None and is_protected_fn(entry_path):
                            return _deny(
                                f"Recursive deletion target {real_target!r} contains protected descendant {entry_path!r}."
                            )
                        try:
                            est = entry.stat(follow_symlinks=False)
                        except OSError:
                            return _deny(
                                f"Unable to stat descendant {entry_path!r} safely during recursive deletion check (fail-closed)."
                            )
                        if est.st_dev != root_dev:
                            return _deny(
                                f"Recursive deletion target {real_target!r} contains cross-filesystem descendant {entry_path!r}."
                            )
                        if stat.S_ISDIR(est.st_mode) and not stat.S_ISLNK(est.st_mode):
                            stack.append(entry_path)
            except OSError:
                return _deny(
                    f"Unable to inspect directory {cur_dir!r} safely during recursive deletion check (fail-closed)."
                )

    return "force_ask", f"[G3:SCRATCH_RECURSIVE_CONFIRM] {real_target}"


def classify_recursive_delete_targets(
    targets,
    *,
    mode: str,
    cwd=None,
    is_protected_fn=None,
    is_critical_root_fn=None,
    scratch_roots=None,
    custom_policy=None,
    has_force: bool = False,
    no_preserve_root: bool = False,
    wrapped: bool = False,
):
    """Evaluate all recursive-delete targets; overall verdict is the strictest across all targets."""
    if not targets:
        return _deny("Recursive deletion without explicit literal targets is strictly denied.")

    confirmed_paths = []
    for raw_target in targets:
        verdict, reason = classify_recursive_delete_target(
            raw_target,
            mode=mode,
            cwd=cwd,
            is_protected_fn=is_protected_fn,
            is_critical_root_fn=is_critical_root_fn,
            scratch_roots=scratch_roots,
            custom_policy=custom_policy,
            has_force=has_force,
            no_preserve_root=no_preserve_root,
            wrapped=wrapped,
        )
        if verdict != "force_ask":
            return "deny", reason
        prefix = "[G3:SCRATCH_RECURSIVE_CONFIRM] "
        confirmed_paths.append(reason[len(prefix) :] if reason.startswith(prefix) else reason)

    return "force_ask", "[G3:SCRATCH_RECURSIVE_CONFIRM] " + ", ".join(confirmed_paths)
