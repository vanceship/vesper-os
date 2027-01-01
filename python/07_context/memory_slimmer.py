#!/usr/bin/env python3
"""Verbatim Markdown offloading with a SHA-256 recovery journal."""

from __future__ import annotations

from datetime import datetime, timezone
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import uuid

SCHEMA_VERSION = "1.0"
DEFAULT_TARGET_BYTES = 3500
DEFAULT_MIN_ENTRY_BYTES = 140

_PIN_MARKER_RE = re.compile(r"(?:<!--\s*vesper:pin\s*-->|\[PIN\])", re.IGNORECASE)
_HARD_EN_RE = re.compile(r"\b(?:NEVER|MUST|CRITICAL|FORBIDDEN|DO\s+NOT|REDLINE|SECRET)\b", re.IGNORECASE)
# Pure-ASCII Unicode escapes for CJK hard-rule tokens (redline/strictly-forbid/never/must/forbid/secret).
_HARD_CJK_RE = re.compile(r"(?:\u7ea2\u7ebf|\u4e25\u7981|\u7edd\u4e0d|\u5fc5\u987b|\u7981\u6b62|\u4e0d\u5f97|\u5bc6\u94a5)")
_POINTER_RE = re.compile(
    r"(?:\(sha256:[0-9a-f]{8,64}\)|->\s*\[[^\]]+\]\([^)]+\.md\)|\]\((?:\.?/)?memory/[^)]+\.md\))",
    re.IGNORECASE,
)
_DATE_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
_BULLET_START_RE = re.compile(r"^[-*]\s+")
_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_H2_START_RE = re.compile(r"^##\s+(.+)$")
_SLUG_RE = re.compile(r"[^a-z0-9_-]+")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_manifest(path: Path, data: Mapping[str, Any]) -> None:
    _atomic_write_bytes(path, (json.dumps(data, indent=2) + "\n").encode("utf-8"), mode=0o600)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _pin_reason(text: str) -> Optional[str]:
    if _PIN_MARKER_RE.search(text):
        return "explicit_pin_marker"
    if _HARD_EN_RE.search(text):
        return "hard_rule_keyword_en"
    if _HARD_CJK_RE.search(text):
        return "hard_rule_keyword_cjk"
    return None


def _short_label(raw_text: str, heading: str = "") -> str:
    first = next((ln.strip() for ln in raw_text.splitlines() if ln.strip()), "")
    first = _DATE_RE.sub("", re.sub(r"^(?:##+\s*|[-*]\s*)", "", first)).strip(" -:|")
    first = " ".join((first or heading.strip() or "archived note").replace("[", "(").replace("]", ")").split())
    return (first[:45].rstrip() + "...") if len(first) > 48 else first


def _safe_slug(text: str) -> str:
    return (_SLUG_RE.sub("_", text.lower()).strip("_")[:32] or "archive")


def _make_entry(raw: str, start_line: int, heading: str, heading_pinned: Optional[str]) -> Dict[str, Any]:
    pin = heading_pinned or _pin_reason(raw)
    dm = _DATE_RE.search(raw)
    return {
        "kind": "entry", "raw_text": raw, "start_line": start_line, "bytes": len(raw.encode("utf-8")),
        "date": dm.group(1) if dm else "", "heading": heading, "label": _short_label(raw, heading),
        "pinned": pin is not None, "pin_reason": pin, "already_pointer": bool(_POINTER_RE.search(raw)),
    }


def _split_top_bullets(lines: Sequence[str], fenced: Sequence[bool], start_line: int,
                       heading: str, heading_pinned: Optional[str]) -> List[Dict[str, Any]]:
    segments: List[Dict[str, Any]] = []
    buf: List[str] = []
    buf_start = start_line
    in_bullet = False

    def _flush(as_entry: bool) -> None:
        nonlocal buf
        if not buf:
            return
        raw = "".join(buf)
        segments.append(_make_entry(raw, buf_start, heading, heading_pinned) if as_entry else {"kind": "fixed", "raw_text": raw, "bytes": len(raw.encode("utf-8"))})
        buf = []

    for idx, line in enumerate(lines):
        if not fenced[idx] and _BULLET_START_RE.match(line):
            _flush(in_bullet)
            in_bullet, buf_start = True, start_line + idx
            buf.append(line)
        elif in_bullet:
            if (fenced[idx] and idx and fenced[idx - 1]) or line.startswith((" ", "\t")) or (line.strip() == "" and idx + 1 < len(lines) and lines[idx + 1].startswith((" ", "\t"))):
                buf.append(line)
            else:
                _flush(True)
                in_bullet = False
                buf.append(line)
        else:
            buf.append(line)
    _flush(in_bullet)
    return segments


def parse_memory_segments(text: str) -> List[Dict[str, Any]]:
    """Parse Markdown memory file into lossless segments (`"".join(raw_text) == text`)."""
    lines = text.splitlines(keepends=True)
    fence = ""
    fenced: List[bool] = []
    for line in lines:
        marker = _FENCE_RE.match(line.rstrip("\r\n"))
        fenced.append(bool(fence or marker))
        if marker:
            run, tail = marker.groups()
            if not fence:
                fence = run
            elif run[0] == fence[0] and len(run) >= len(fence) and not tail.strip():
                fence = ""

    headings = [i for i, ln in enumerate(lines) if not fenced[i] and _H2_START_RE.match(ln)]
    first = headings[0] if headings else len(lines)
    segments = _split_top_bullets(lines[:first], fenced[:first], 1, "", None)
    for h_idx, end_idx in zip(headings, headings[1:] + [len(lines)]):
        heading = lines[h_idx]
        title = heading.strip()[2:].strip()
        h_pin = _pin_reason(heading)
        body, flags = lines[h_idx + 1:end_idx], fenced[h_idx + 1:end_idx]
        if sum(1 for line, flag in zip(body, flags) if not flag and _BULLET_START_RE.match(line)) >= 2:
            segments.append({"kind": "fixed", "raw_text": heading, "bytes": len(heading.encode("utf-8"))})
            segments.extend(_split_top_bullets(body, flags, h_idx + 2, title, h_pin))
        else:
            segments.append(_make_entry("".join(lines[h_idx:end_idx]), h_idx + 1, title, h_pin))
    return segments


def _resolve_journal_dir(state_dir: Optional[Path], target_file: Optional[Path] = None) -> Path:
    default = (target_file.parent if target_file is not None else Path.cwd().resolve()) / ".vesper"
    return (Path(state_dir).expanduser().resolve() if state_dir is not None else default) / "slim_journal"


def _ensure_secure_dir(path: Path) -> None:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlink directory: {path}")
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def _atomic_write_bytes(dest: Path, data: bytes, mode: Optional[int] = None) -> None:
    if os.path.islink(dest):
        raise ValueError(f"Refusing to overwrite symlink: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".vesper_slim_", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp_name, mode)
        if os.path.islink(dest):
            raise ValueError(f"Refusing to replace symlink: {dest}")
        os.replace(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _resolve_out_dir(target_file: Path, out_dir: Optional[Path]) -> Path:
    root = target_file.parent
    cand = root / ("memory" if out_dir is None else Path(out_dir).expanduser())
    resolved = cand.resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(f"Destination directory escapes target root: {cand}")
    if resolved != cand or cand.is_symlink():
        raise ValueError(f"Refusing non-canonical destination directory: {cand}")
    return resolved


def _dest_filename_for_entry(seg: Mapping[str, Any]) -> str:
    date = seg["date"]
    name = date[:7] if date else _safe_slug(seg["heading"] or seg["label"])
    return f"offloaded_{name}.md"


def _build_plan_internal(
    target_file: Path, *, target_bytes: int = DEFAULT_TARGET_BYTES,
    out_dir: Optional[Path] = None, min_entry_bytes: int = DEFAULT_MIN_ENTRY_BYTES,
) -> Dict[str, Any]:
    raw_target = Path(target_file).expanduser()
    st = raw_target.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Target must be a regular non-symlink file: {raw_target}")
    resolved_target = raw_target.resolve()

    orig_bytes = resolved_target.read_bytes()
    orig_sha = _sha256_bytes(orig_bytes)
    orig_text = orig_bytes.decode("utf-8")
    before_bytes = len(orig_bytes)
    resolved_out_dir = _resolve_out_dir(resolved_target, out_dir)
    segments = parse_memory_segments(orig_text)

    pinned_cnt = short_cnt = 0
    eligible: List[int] = []
    for idx, seg in enumerate(segments):
        if seg["kind"] != "entry":
            continue
        if seg["pinned"]:
            pinned_cnt += 1
        elif seg["already_pointer"] or int(seg["bytes"]) < int(min_entry_bytes):
            short_cnt += 1
        else:
            eligible.append(idx)

    eligible.sort(key=lambda i: (0 if segments[i]["date"] else 1, segments[i]["date"], -int(segments[i]["bytes"]), i))

    selected: Dict[int, Dict[str, Any]] = {}
    projected = before_bytes
    tx_id = f"slim-{datetime.fromtimestamp(time.time(), tz=timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

    if before_bytes > int(target_bytes):
        for seg_idx in eligible:
            if projected <= int(target_bytes):
                break
            seg = segments[seg_idx]
            raw_b = seg["raw_text"].encode("utf-8")
            blk_sha = _sha256_bytes(raw_b)
            dest_file = resolved_out_dir / _dest_filename_for_entry(seg)
            rel_link = dest_file.relative_to(resolved_target.parent).as_posix()
            tag = seg["date"] or (seg["heading"] or "note")
            nl = "\r\n" if raw_b.endswith(b"\r\n") else "\n" if raw_b.endswith(b"\n") else ""
            idx_line = f"- {tag} {seg['label']} -> [{rel_link}]({rel_link}) (sha256:{blk_sha[:12]}){nl}"
            idx_b = len(idx_line.encode("utf-8"))
            if idx_b >= len(raw_b):
                short_cnt += 1
                continue
            selected[seg_idx] = {
                "seg_idx": seg_idx, "date_or_tag": tag, "label": seg["label"], "bytes": len(raw_b),
                "index_bytes": idx_b, "sha256": blk_sha, "raw_text": seg["raw_text"], "index_line": idx_line,
                "dest_file": str(dest_file), "dest_rel_path": rel_link,
            }
            projected -= len(raw_b) - idx_b

    new_text = "".join(selected[i]["index_line"] if i in selected else s["raw_text"] for i, s in enumerate(segments))
    new_bytes_raw = new_text.encode("utf-8")
    moves = [selected[k] for k in sorted(selected.keys())]
    diff_preview = "".join(
        difflib.unified_diff(
            orig_text.splitlines(keepends=True), new_text.splitlines(keepends=True),
            fromfile=resolved_target.name, tofile=f"{resolved_target.name} (slimmed)", n=2,
        )
    )
    return {
        "tx_id": tx_id, "source_path": str(resolved_target), "source_sha256": orig_sha,
        "orig_bytes_raw": orig_bytes, "new_bytes_raw": new_bytes_raw, "before_bytes": before_bytes,
        "projected_after_bytes": len(new_bytes_raw), "saved_bytes": max(0, before_bytes - len(new_bytes_raw)),
        "target_bytes": int(target_bytes), "pinned_kept_count": pinned_cnt,
        "short_or_pointer_kept_count": short_cnt, "offload_count": len(moves), "moves": moves,
        "destination_files": sorted({m["dest_file"] for m in moves}), "diff_preview": diff_preview,
    }


def _non_resident_summary(moves: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    return [
        {"index": idx, "date_or_tag": m["date_or_tag"], "label": m["label"], "bytes": m["bytes"],
         "sha256": m["sha256"], "dest_rel_path": m["dest_rel_path"]}
        for idx, m in enumerate(moves, start=1)
    ]


def plan_memory_slim(
    target_file: Path, *, target_bytes: int = DEFAULT_TARGET_BYTES,
    out_dir: Optional[Path] = None, min_entry_bytes: int = DEFAULT_MIN_ENTRY_BYTES,
) -> Dict[str, Any]:
    """Read-only plan preview for lossless memory slimming."""
    p = _build_plan_internal(target_file, target_bytes=target_bytes, out_dir=out_dir, min_entry_bytes=min_entry_bytes)
    can_shrink = p["projected_after_bytes"] < p["before_bytes"]
    return {
        "ok": True, "mode": "plan", "schema_version": SCHEMA_VERSION,
        "source_path": p["source_path"], "source_sha256": p["source_sha256"],
        "before_bytes": p["before_bytes"], "projected_after_bytes": p["projected_after_bytes"],
        "saved_bytes": p["saved_bytes"], "target_bytes": p["target_bytes"],
        "can_shrink": can_shrink, "reason": None if can_shrink else "NO_SHRINK_POSSIBLE",
        "pinned_kept_count": p["pinned_kept_count"], "short_or_pointer_kept_count": p["short_or_pointer_kept_count"],
        "offload_count": p["offload_count"], "non_resident_summary": _non_resident_summary(p["moves"]),
        "destination_files": p["destination_files"], "diff_preview": p["diff_preview"],
    }


def apply_memory_slim(
    target_file: Path, *, target_bytes: int = DEFAULT_TARGET_BYTES,
    out_dir: Optional[Path] = None, min_entry_bytes: int = DEFAULT_MIN_ENTRY_BYTES,
    state_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Atomically offload non-pinned memory blocks with byte-conservation proof and journal."""
    p = _build_plan_internal(target_file, target_bytes=target_bytes, out_dir=out_dir, min_entry_bytes=min_entry_bytes)
    if p["projected_after_bytes"] >= p["before_bytes"] or p["offload_count"] == 0:
        return {
            "ok": False, "mode": "apply", "schema_version": SCHEMA_VERSION, "reason": "NO_SHRINK_POSSIBLE",
            "source_path": p["source_path"], "source_sha256": p["source_sha256"],
            "before_bytes": p["before_bytes"], "projected_after_bytes": p["projected_after_bytes"], "saved_bytes": 0,
            "pinned_kept_count": p["pinned_kept_count"], "short_or_pointer_kept_count": p["short_or_pointer_kept_count"],
            "offload_count": 0,
        }

    source_path = Path(p["source_path"])
    if os.path.islink(source_path) or _sha256_file(source_path) != p["source_sha256"]:
        raise RuntimeError("Source file changed or became symlink before apply")
    for dest in map(Path, p["destination_files"]):
        if dest.is_symlink() or (dest.exists() and not dest.is_file()):
            raise ValueError(f"Refusing non-regular archive file: {dest}")

    tx_id = p["tx_id"]
    journal_dir = _resolve_journal_dir(state_dir, source_path)
    backup_dir = journal_dir / "backups" / tx_id
    for d in (journal_dir, journal_dir / "backups", backup_dir):
        _ensure_secure_dir(d)

    by_dest: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
    for blk_idx, mv in enumerate(p["moves"], start=1):
        by_dest.setdefault(mv["dest_file"], []).append((blk_idx, mv))

    src_bak = backup_dir / "source.bak"
    _atomic_write_bytes(src_bak, p["orig_bytes_raw"], mode=0o600)
    dest_records: List[Dict[str, Any]] = []
    dest_payloads: Dict[str, bytes] = {}
    for d_idx, dest_str in enumerate(sorted(by_dest.keys()), start=1):
        dest_path = Path(dest_str)
        existed = dest_path.exists()
        pre_bytes = dest_path.read_bytes() if existed else b""
        bak_path = (backup_dir / f"dest_{d_idx}.bak") if existed else None
        if bak_path is not None:
            _atomic_write_bytes(bak_path, pre_bytes, mode=0o600)
        chunks: List[str] = []
        if existed:
            pre_txt = pre_bytes.decode("utf-8")
            chunks.append(pre_txt + ("\n\n" if pre_txt and not pre_txt.endswith("\n") else "\n"))
        else:
            chunks.append(f"# VesperOS Offloaded Memory ({dest_path.name})\n\n")
        for blk_idx, mv in by_dest[dest_str]:
            tail = "" if mv["raw_text"].endswith("\n") else "\n"
            chunks.append(
                f"<!-- vesper-slim:tx={tx_id} block={blk_idx} sha256={mv['sha256']} -->\n"
                f"{mv['raw_text']}{tail}<!-- /vesper-slim:tx={tx_id} block={blk_idx} -->\n\n"
            )
        dest_payloads[dest_str] = "".join(chunks).encode("utf-8")
        dest_records.append({
            "path": dest_str, "existed": existed,
            "pre_sha256": _sha256_bytes(pre_bytes) if existed else None,
            "post_sha256": _sha256_bytes(dest_payloads[dest_str]), "backup_path": str(bak_path) if bak_path else None,
        })

    manifest_path = journal_dir / f"{tx_id}.json"
    manifest: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION, "tx_id": tx_id, "status": "applying", "created_at": _utc_now_iso(),
        "source": {"path": str(source_path), "pre_sha256": p["source_sha256"], "backup_path": str(src_bak),
                   "post_sha256": _sha256_bytes(p["new_bytes_raw"])},
        "destinations": dest_records, "before_bytes": p["before_bytes"], "after_bytes": p["projected_after_bytes"],
        "saved_bytes": p["saved_bytes"], "offload_count": p["offload_count"], "pinned_kept_count": p["pinned_kept_count"],
        "moved_blocks": _non_resident_summary(p["moves"]),
    }
    _write_manifest(manifest_path, manifest)
    written: List[Dict[str, Any]] = []
    try:
        for drec in dest_records:
            _atomic_write_bytes(Path(drec["path"]), dest_payloads[drec["path"]])
            written.append(drec)
        for drec in dest_records:
            raw_disk = Path(drec["path"]).read_bytes()
            if raw_disk != dest_payloads[drec["path"]]:
                raise RuntimeError(f"Byte conservation verification failed for {drec['path']}")
            drec["post_sha256"] = _sha256_bytes(raw_disk)
    except Exception:
        for drec in reversed(written):
            dp = Path(drec["path"])
            if drec["existed"] and drec["backup_path"]:
                _atomic_write_bytes(dp, Path(drec["backup_path"]).read_bytes())
            elif not drec["existed"] and dp.exists() and not os.path.islink(dp):
                try:
                    dp.unlink()
                except OSError:
                    pass
        manifest["status"] = "aborted"
        _write_manifest(manifest_path, manifest)
        raise

    if source_path.is_symlink() or _sha256_file(source_path) != p["source_sha256"]:
        raise RuntimeError("Source file changed before replacement")
    _atomic_write_bytes(source_path, p["new_bytes_raw"])
    post_src_sha = manifest["source"]["post_sha256"]
    if _sha256_file(source_path) != post_src_sha:
        raise RuntimeError("Slimmed source SHA-256 verification failed")
    manifest["status"] = "applied"
    manifest["conservation_verified"] = True
    _write_manifest(manifest_path, manifest)
    return {
        "ok": True, "mode": "apply", "schema_version": SCHEMA_VERSION, "tx_id": tx_id,
        "journal_dir": str(journal_dir), "source_path": str(source_path),
        "source_pre_sha256": p["source_sha256"], "source_post_sha256": post_src_sha,
        "before_bytes": p["before_bytes"], "after_bytes": p["projected_after_bytes"], "saved_bytes": p["saved_bytes"],
        "pinned_kept_count": p["pinned_kept_count"], "short_or_pointer_kept_count": p["short_or_pointer_kept_count"],
        "offload_count": p["offload_count"], "conservation_verified": True,
        "destination_files": p["destination_files"], "non_resident_summary": _non_resident_summary(p["moves"]),
    }


def _load_manifests(journal_dir: Path) -> List[Tuple[Path, Dict[str, Any]]]:
    if not journal_dir.is_dir():
        return []
    out: List[Tuple[Path, Dict[str, Any]]] = []
    for p in sorted(journal_dir.glob("*.json")):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict) and isinstance(data.get("tx_id"), str):
            out.append((p, data))
    out.sort(key=lambda item: (str(item[1].get("created_at") or "").rstrip("Z"), item[1]["tx_id"]))
    return out


def undo_memory_slim(
    *, tx_id: Optional[str] = None, latest: bool = False,
    state_dir: Optional[Path] = None, force: bool = False,
) -> Dict[str, Any]:
    """Conflict-safe atomic undo restoring original source and destination bytes."""
    journal_dir = _resolve_journal_dir(state_dir, None)
    manifests = _load_manifests(journal_dir)
    if not manifests:
        return {"ok": False, "reason": "NO_TRANSACTIONS_FOUND", "journal_dir": str(journal_dir)}
    active = {"applied", "applying", "undoing"}
    chosen = next((pair for pair in manifests if pair[1]["tx_id"] == tx_id), None) if tx_id else next(
        (pair for pair in reversed(manifests) if pair[1].get("status") in active), None
    )
    if chosen is None:
        return {"ok": False, "reason": "TRANSACTION_NOT_FOUND", "tx_id": tx_id, "journal_dir": str(journal_dir)}

    manifest_path, manifest = chosen
    status = manifest.get("status")
    if status not in active:
        return {"ok": False, "reason": f"TRANSACTION_NOT_APPLIED:{status}", "tx_id": manifest["tx_id"]}

    src_info = manifest["source"]
    conflicts, unsafe, originals = [], [], []
    for record in [src_info, *manifest["destinations"]]:
        path = Path(record["path"])
        if path.is_symlink() or (path.exists() and not path.is_file()):
            unsafe.append(str(path))
            continue
        current = _sha256_file(path) if path.is_file() else None
        before, after = record["pre_sha256"], record["post_sha256"]
        if current != after and (status == "applied" or current != before):
            conflicts.append(str(path))
        originals.append((path, record, current))
    if unsafe or (conflicts and not force):
        return {"ok": False, "reason": "CONFLICT_POST_EDIT", "tx_id": manifest["tx_id"],
                "conflicted_paths": unsafe + conflicts}

    # Validate every required backup before changing the journal or any target.
    recovery = []
    for path, record, current in originals:
        before = record["pre_sha256"]
        data = Path(record["backup_path"]).read_bytes() if before is not None else None
        if data is not None and _sha256_bytes(data) != before:
            raise RuntimeError(f"Undo backup SHA-256 mismatch: {path}")
        recovery.append((path, current != before, data, before, record.get("pre_mode")))

    manifest["status"] = "undoing"
    _write_manifest(manifest_path, manifest)
    restored, unlinked = [], []
    for path, changed, data, before, mode in reversed(recovery):
        if not changed:
            continue
        if data is None:
            path.unlink(missing_ok=True)
            unlinked.append(str(path))
        else:
            _atomic_write_bytes(path, data, mode=mode)
            if _sha256_file(path) != before:
                raise RuntimeError(f"Restored SHA-256 verification failed: {path}")
            restored.append(str(path))

    manifest["status"] = "undone"
    manifest["undone_at"] = _utc_now_iso()
    _write_manifest(manifest_path, manifest)
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "tx_id": manifest["tx_id"], "status": "undone",
        "forced": bool(force), "restored_files": restored, "unlinked_files": unlinked,
        "restored_source_sha256": src_info["pre_sha256"],
    }


def slim_status(*, state_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Summarize memory slimming transactions in the journal."""
    journal_dir = _resolve_journal_dir(state_dir, None)
    rows: List[Dict[str, Any]] = []
    total_saved = 0
    latest_applied: Optional[str] = None
    for _, m in _load_manifests(journal_dir):
        st = str(m.get("status") or "unknown")
        saved = int(m.get("saved_bytes") or 0)
        if st == "applied":
            total_saved += saved
            latest_applied = m["tx_id"]
        rows.append({
            "tx_id": m["tx_id"], "status": st, "created_at": m.get("created_at"),
            "source_path": m.get("source", {}).get("path"), "before_bytes": m.get("before_bytes"),
            "after_bytes": m.get("after_bytes"), "saved_bytes": saved, "offload_count": m.get("offload_count"),
        })
    return {
        "ok": True, "schema_version": SCHEMA_VERSION, "journal_dir": str(journal_dir),
        "transaction_count": len(rows), "latest_applied_tx": latest_applied,
        "active_saved_bytes": total_saved, "transactions": rows,
    }
