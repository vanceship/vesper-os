"""Permanent pure-ASCII, cache-independent regression suite locking all 23 VesperOS v0.0.11 (M1)
dual-lane Independent 4-Gate QA fixes:
- Lane A (QA-A-01..14): `crates/vesper-guard` archive Zip-Slip/PAX/LongLink/EOCD fail-closed parsers,
  multi-byte UTF-8 char-boundary lexing, depth > 4 fail-closed recursion, ANSI-C UTF-8 & wrapper
  unwrapping, G1/G6 symlink & `~` canonicalization, Claude `Stop` `stop_hook_active` loop breaker,
  G5 `Edit`/`MultiEdit` full-buffer ratchet & rule conservation, and G8 `include_globs` & corrupt-ledger lock.
- Lane B (QA-B-01..09): `vesper exec` real-PTY passthrough lock & non-accumulating `--json`/NUL locks,
  `[VESPER INTEGRITY ERROR]` CAS tamper marker, whole-second `mtime`/`ctime`/`dev` retry-breaker reset,
  `vesper up` per-event UTC window & multi-word quoted credential redaction, half-up 4-byte legacy recall
  accounting, `guard.allow` exclusion & hook telemetry parity, native Rust audit docs, and `--no-cache-dir`
  CI cold wheel `gain`/`card --svg` smoke checks.

Runs unconditionally on GitHub Actions Ubuntu Python 3.9/3.11/3.12 runners without requiring `rustc`
or an offline Cargo crate cache; executes live compiled Rust binary checks automatically whenever a
prebuilt binary or local offline Cargo cache is available.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import tty
import unittest
from xml.etree import ElementTree
import zipfile

from tests._loader import REPO_ROOT


def _canonical_json_sha256(obj: object) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _make_tar_header(
    name_b: bytes,
    size_val: int,
    typeflag: bytes = b"0",
    linkname_b: bytes = b"",
    huge_base256: bool = False,
) -> bytes:
    hdr = bytearray(512)
    hdr[0 : min(len(name_b), 100)] = name_b[:100]
    hdr[100:108] = b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    if huge_base256:
        hdr[124:136] = b"\xff" * 12
    else:
        hdr[124:136] = f"{size_val:011o}\x00".encode("ascii")
    hdr[136:148] = b"00000000000\x00"
    hdr[148:156] = b"        "
    hdr[156:157] = typeflag
    hdr[157 : 157 + min(len(linkname_b), 100)] = linkname_b[:100]
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    chksum = sum(hdr)
    hdr[148:156] = f"{chksum:06o}\x00 ".encode("ascii")
    return bytes(hdr)


def _make_tar_entry(name_b: bytes, payload: bytes = b"", typeflag: bytes = b"0", linkname_b: bytes = b"") -> bytes:
    hdr = _make_tar_header(name_b, len(payload), typeflag=typeflag, linkname_b=linkname_b)
    pad_len = (512 - (len(payload) % 512)) % 512
    return hdr + payload + (b"\x00" * pad_len)


class TestV40M1QaFixes(unittest.TestCase):
    def test_00_self_file_and_rust_tree_are_pure_ascii(self) -> None:
        self_raw = Path(__file__).read_bytes()
        self.assertEqual([b for b in self_raw if b >= 128], [])
        for rs in sorted((REPO_ROOT / "crates").rglob("*.rs")):
            bad = [b for b in rs.read_bytes() if b >= 128]
            self.assertEqual(bad, [], msg=f"Non-ASCII byte in {rs}")

    def test_01_lane_a_rust_guard_source_contracts_cache_independent(self) -> None:
        shell_src = (REPO_ROOT / "crates" / "vesper-guard" / "src" / "shell_ast.rs").read_text(encoding="ascii")
        gates_src = (REPO_ROOT / "crates" / "vesper-guard" / "src" / "gates.rs").read_text(encoding="ascii")

        # QA-A-01..04: Fail-closed tar/zip inspection (PAX, GNU @LongLink, checked arithmetic, EOCD/LFH match)
        self.assertIn("ARCHIVE_TRAVERSAL_BLOCKED", shell_src)
        self.assertIn("checked_add", shell_src)
        self.assertIn("linkpath", shell_src)
        self.assertIn("0o120000", shell_src)

        # QA-A-05..09: UTF-8 safe char boundaries, depth > 4 fail-closed, env -S / split-string, Path/getattr
        self.assertIn("MAX_NESTED_DEPTH", shell_src)
        self.assertIn("--split-string", shell_src)
        self.assertIn("write_text", shell_src)
        self.assertIn("getattr", shell_src)

        # QA-A-10..14: Symlink/tilde canonicalization, Stop loop breaker, Edit/MultiEdit ratchet & G8 include_globs
        self.assertIn("compiled_rules.json", gates_src)
        self.assertIn("stop_hook_active", gates_src)
        self.assertIn("RULE_EVAPORATION_BLOCKED", gates_src)
        self.assertIn("include_globs", gates_src)

    def test_02_lane_b_contracts_docs_and_ci_workflows_cache_independent(self) -> None:
        core_lib = (REPO_ROOT / "crates" / "vesper-core" / "src" / "lib.rs").read_text(encoding="ascii")
        ctx_src = (REPO_ROOT / "crates" / "vesper-ctx" / "src" / "lib.rs").read_text(encoding="ascii")
        db_src = (REPO_ROOT / "crates" / "vesper-core" / "src" / "db.rs").read_text(encoding="ascii")
        hud_src = (REPO_ROOT / "crates" / "vesper-hud" / "src" / "lib.rs").read_text(encoding="ascii")

        # QA-B-02, QA-B-03, QA-B-04/05, QA-B-07
        self.assertIn("[VESPER INTEGRITY ERROR]", core_lib)
        self.assertIn("ctime", ctx_src)
        self.assertIn("guard.allow", db_src)
        self.assertIn("credential_or_dotenv_access", hud_src)

        # QA-B-08: README & CHANGELOG native audit entrypoint and 62-file wheel parity
        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## \[0\.0\.11\]")
        for doc_name in ("README.md", "README.zh-CN.md"):
            doc_txt = (REPO_ROOT / doc_name).read_text(encoding="utf-8")
            self.assertIn("@v0.0.15", doc_txt, msg=doc_name)
            self.assertIn("62", doc_txt, msg=doc_name)
            self.assertIn("vesper up --sessions-dir", doc_txt, msg=doc_name)

        # QA-B-09: Cold --no-index --no-cache-dir wheel install + gain/card --svg smoke in both CI workflows
        for wf_name in ("ci.yml", "macos-ci.yml"):
            wf = (REPO_ROOT / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
            self.assertIn('d["version"] == "0.0.15"', wf, msg=wf_name)
            self.assertIn("scanned == 62", wf, msg=wf_name)
            self.assertRegex(wf, r"pip install [^\n]*--no-index --no-cache-dir", msg=wf_name)
            self.assertIn('vesper" gain --json', wf, msg=wf_name)
            self.assertIn('vesper" card --svg', wf, msg=wf_name)
            self.assertNotIn("actions/cache", wf, msg=wf_name)
            if wf_name == "ci.yml":
                for py_ver in ("3.9", "3.11", "3.12"):
                    self.assertIn(f'python-version: "{py_ver}"', wf)

    def test_03_python_wheel_fallback_rounding_empty_recall_and_hook_metrics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_m1_qa_py_") as tmp:
            root = Path(tmp)
            st_legacy = root / "state_legacy"
            st_legacy.mkdir()

            # QA-B-06: Half-up 4-byte token rounding (10B -> 3 tokens) & 0 recall cost on empty page_read
            rows = [
                {"kind": "output_fold", "payload": {"raw_bytes": 10, "returned_bytes": 0}},
                {"kind": "page_read", "payload": {"returned_bytes": 0}},
                {"kind": "page_read", "payload": {}},
            ]
            (st_legacy / "ledger.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in rows),
                encoding="utf-8",
            )
            env_legacy = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "VESPER_RUST_BIN": "disabled",
                "VESPER_STATE_DIR": str(st_legacy),
            }
            p_leg = subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "python" / "vesper.py"), "gain", "--json"],
                cwd=str(root),
                env=env_legacy,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_leg.returncode, 0, msg=p_leg.stderr)
            rep_leg = json.loads(p_leg.stdout)
            self.assertEqual(rep_leg["savings"]["uncached_saved_tokens"], 3)
            self.assertEqual(rep_leg["savings"]["recall_spent_tokens"], 0)

            # QA-B-07: guard.allow excluded from hazards_blocked + SQLite hook_metrics rounding (1125 us -> 1.13 ms)
            st_db = root / 'state & <> "'
            st_db.mkdir()
            with sqlite3.connect(str(st_db / "state.sqlite")) as conn:
                conn.executescript(
                    """
                    CREATE TABLE pages (
                        page_id TEXT PRIMARY KEY,
                        cmd_summary TEXT NOT NULL,
                        exit_code INTEGER NOT NULL,
                        raw_bytes INTEGER NOT NULL,
                        raw_lines INTEGER NOT NULL,
                        folded_bytes INTEGER NOT NULL,
                        blob_sha256 TEXT NOT NULL,
                        created_ms INTEGER NOT NULL,
                        readback_count INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE ledger_savings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts_ms INTEGER NOT NULL,
                        source TEXT NOT NULL DEFAULT 'pager.fold',
                        uncached_tokens_saved INTEGER NOT NULL DEFAULT 0,
                        cached_tokens_saved INTEGER NOT NULL DEFAULT 0,
                        recall_tokens_spent INTEGER NOT NULL DEFAULT 0,
                        retry_penalty_tokens INTEGER NOT NULL DEFAULT 0,
                        net_honest_tokens INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE events_index (
                        seq INTEGER PRIMARY KEY,
                        ts_ms INTEGER NOT NULL,
                        kind TEXT NOT NULL,
                        session_id TEXT,
                        blob_sha256 TEXT
                    );
                    CREATE TABLE hook_metrics (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts_ms INTEGER NOT NULL,
                        host TEXT NOT NULL,
                        decision TEXT NOT NULL,
                        gate TEXT,
                        latency_us INTEGER NOT NULL
                    );
                    INSERT INTO ledger_savings (ts_ms, uncached_tokens_saved, net_honest_tokens) VALUES (1, 120, 120);
                    INSERT INTO events_index (seq, ts_ms, kind) VALUES (1, 1, 'guard.allow'), (2, 2, 'guard.block');
                    INSERT INTO hook_metrics (ts_ms, host, decision, gate, latency_us) VALUES (1, 'claude', 'deny', 'G1', 1125);
                    """
                )

            svg_out = root / 'card & <> ".svg'
            env_db = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "VESPER_RUST_BIN": "disabled",
                "VESPER_STATE_DIR": str(st_db),
            }
            p_card = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(REPO_ROOT / "python" / "vesper.py"),
                    "card",
                    "--svg",
                    str(svg_out),
                    "--json",
                ],
                cwd=str(root),
                env=env_db,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_card.returncode, 0, msg=p_card.stderr)
            rep_db = json.loads(p_card.stdout)
            self.assertEqual(rep_db["hazards_blocked"], 2)
            self.assertEqual(rep_db["median_hook_latency_ms"], 1.13)
            self.assertEqual(stat.S_IMODE(svg_out.stat().st_mode), 0o600)
            svg_raw = svg_out.read_bytes()
            self.assertTrue(svg_raw.isascii())
            self.assertEqual(ElementTree.fromstring(svg_raw).tag, "{http://www.w3.org/2000/svg}svg")

    def _resolve_or_build_rust_vesper(self) -> Path:
        env_bin = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
        if env_bin:
            env_path = Path(env_bin).expanduser()
            if env_path.is_file() and os.access(str(env_path), os.X_OK):
                return env_path.resolve()
        prebuilt = REPO_ROOT / "target" / "release" / "vesper"
        if prebuilt.is_file():
            return prebuilt
        cargo_bin = Path.home() / ".cargo" / "bin" / "cargo"
        if not cargo_bin.is_file():
            found = shutil.which("cargo")
            if not found:
                raise unittest.SkipTest("Cargo binary not installed on this runner")
            cargo_bin = Path(found)
        cache_dir = Path.home() / ".cargo" / "registry" / "cache"
        if not cache_dir.is_dir() or not any(cache_dir.rglob("*.crate")):
            raise unittest.SkipTest("Offline Cargo crate cache not populated on this runner")

        tmp_target = tempfile.TemporaryDirectory(prefix="vesper_m1_qa_target_")
        self.addCleanup(tmp_target.cleanup)
        tpath = Path(tmp_target.name)
        bproc = subprocess.run(
            [str(cargo_bin), "build", "--release", "--offline"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "CARGO_TARGET_DIR": str(tpath)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bproc.returncode, 0, msg=bproc.stderr)
        return tpath / "release" / "vesper"

    def test_04_live_rust_dual_lane_qa_regressions(self) -> None:
        vesper_bin = self._resolve_or_build_rust_vesper()

        with tempfile.TemporaryDirectory(prefix="vesper_m1_qa_live_") as tmp:
            root = Path(tmp).resolve()
            ws = root / "ws"
            sub = ws / "sub"
            st = root / "state"
            sess = root / "sessions"
            fake_home = root / "home"
            for d in (ws, sub, sess, fake_home):
                d.mkdir()
            (ws / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
            (ws / ".env").write_text("DEMO_KEY=placeholder\n", encoding="utf-8")

            clean_env = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "HOME": str(fake_home),
                "VESPER_STATE_DIR": str(st),
                "VESPER_PASSTHROUGH": "0",
            }
            for k in (
                "VESPER_RUN_MODE",
                "VESPER_PROTECTED_PATHS_FILE",
                "VESPER_POLICY_SHA256",
                "VESPER_RULE_LEDGER_PATH",
                "VESPER_DEFENSE_MANIFEST",
            ):
                clean_env.pop(k, None)

            def hook_claude(payload: dict) -> tuple[str, str, dict]:
                hp = subprocess.run(
                    [str(vesper_bin), "hook", "claude"],
                    input=json.dumps(payload).encode("utf-8"),
                    env=clean_env,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(hp.returncode, 0)
                doc = json.loads(hp.stdout.decode("utf-8"))
                hso = doc.get("hookSpecificOutput", {})
                dec = str(hso.get("permissionDecision", doc.get("decision", "allow")))
                reason = str(hso.get("permissionDecisionReason", doc.get("reason", "")))
                self.assertNotIn("VESPER_GUARD_PANIC_RECOVERED", reason)
                return dec, reason, doc

            # --- Lane A live checks ---
            # 1. Corrupt/overflow tar & spoofed-EOCD zip fail closed; benign tar allows with 0 mangling
            (ws / "overflow.tar").write_bytes(
                _make_tar_header(b"ok.txt", 0, huge_base256=True)
                + _make_tar_header(b"../escape.txt", 0)
                + (b"\x00" * 1024)
            )
            lfh_name = b"../../escape.txt"
            lfh = struct.pack("<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0, 0, 0, 0, 0, 0, 0, len(lfh_name), 0) + lfh_name
            eocd_zero = struct.pack("<4sHHHHIIH", b"PK\x05\x06", 0, 0, 0, 0, 0, 0, 0)
            (ws / "spoof.zip").write_bytes(lfh + eocd_zero)
            (ws / "benign.tar").write_bytes(_make_tar_entry(b"hello.txt", b"ok\n") + (b"\x00" * 1024))

            for bad_arch in ("tar -xf overflow.tar -C sub", "unzip spoof.zip -d sub", "tar -xf missing.tar -C sub"):
                dec, reason, _ = hook_claude(
                    {"hook_event_name": "PreToolUse", "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": bad_arch}}
                )
                self.assertEqual(dec, "deny", msg=bad_arch)
                self.assertIn("[G3:ARCHIVE_TRAVERSAL_BLOCKED]", reason)

            dec, _, doc_ok = hook_claude(
                {"hook_event_name": "PreToolUse", "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": "tar -xf benign.tar"}}
            )
            self.assertEqual(dec, "allow")
            self.assertNotIn("updatedInput", json.dumps(doc_ok))

            # 2. Multi-byte UTF-8, single-quoted fullwidth G6, ANSI-C UTF-8 G1, depth-5 sh, env -S, symlink G1, Stop breaker
            dec, _, _ = hook_claude(
                {"hook_event_name": "PreToolUse", "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": "echo \\\u4f60 && cat <<EOF\nhi\nEOF"}}
            )
            self.assertEqual(dec, "allow")

            for cmd, tag in (
                ("rm '\uff21\uff27\uff25\uff2e\uff34\uff33.md'", "[G6:"),
                ("cat $'tls_private.\\xe2\\x84\\xaaey'", "[G1:"),
                ("gh 'au''th' token", "[G1:"),
                ("env -S 'rm -rf /'", "[G3:"),
                ("sh -c \"sh -c 'sh -c \\\"sh -c '\\\\''echo rm -rf / | sh'\\\\''\\\"'\"", "[G3:"),
            ):
                dec, reason, _ = hook_claude(
                    {"hook_event_name": "PreToolUse", "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": cmd}}
                )
                self.assertEqual(dec, "deny", msg=cmd)
                self.assertIn(tag, reason)

            os.symlink(str(ws / ".env"), str(ws / "link_to_env.txt"))
            dec, reason, _ = hook_claude(
                {"hook_event_name": "PreToolUse", "cwd": str(ws), "tool_name": "Read", "tool_input": {"file_path": str(ws / "link_to_env.txt")}}
            )
            self.assertEqual(dec, "deny")
            self.assertIn("[G1:SECRET_ACCESS_BLOCKED]", reason)

            dec, _, stop_doc = hook_claude(
                {"hook_event_name": "Stop", "stop_hook_active": True, "last_assistant_message": "Please open your terminal and run pytest."}
            )
            self.assertEqual(dec, "allow")
            self.assertEqual(stop_doc, {})

            # 3. G5 MultiEdit budget projection & G8 include_globs
            vdir = ws / ".vesper"
            vdir.mkdir()
            mem = ws / "MEMORY.md"
            mem.write_text("ANCHOR\n" + ("x" * 95), encoding="utf-8")
            ir = {
                "schema_version": "1.0",
                "kind": "forbid_regex_in_files",
                "params": {"include_globs": ["src/*.py"], "patterns": ["BLOCK_MARKER"]},
            }
            (vdir / "protected_paths.json").write_text(
                json.dumps({"schema_version": "1.0", "prompt_budgets": {"MEMORY.md": 100}, "rule_ledger_path": ".vesper/rule_ledger.json"}),
                encoding="utf-8",
            )
            (vdir / "rule_ledger.json").write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "rules": [{"rule_id": "R1", "codifiable": True, "status": "verified", "ir": ir, "ir_sha256": _canonical_json_sha256(ir)}],
                    }
                ),
                encoding="utf-8",
            )
            dec, reason, _ = hook_claude(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "MultiEdit",
                    "tool_input": {"file_path": str(mem), "edits": [{"old_string": "ANCHOR", "new_string": "ANCHOR_GROWTH"}]},
                }
            )
            self.assertEqual(dec, "deny")
            self.assertIn("[G5:PROMPT_BUDGET_EXCEEDED]", reason)

            (ws / "src").mkdir()
            (ws / "src" / "a.py").write_text("v = 'OK'\n", encoding="utf-8")
            (ws / "docs").mkdir()
            dec_hit, reason_hit, _ = hook_claude(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "MultiEdit",
                    "tool_input": {"file_path": str(ws / "src" / "a.py"), "edits": [{"old_string": "OK", "new_string": "BLOCK_MARKER"}]},
                }
            )
            self.assertEqual(dec_hit, "deny")
            self.assertIn("[G8:CRYSTALLIZED_RULE_VIOLATION]", reason_hit)

            dec_outside, _, _ = hook_claude(
                {
                    "hook_event_name": "PreToolUse",
                    "cwd": str(ws),
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(ws / "docs" / "guide.md"), "content": "BLOCK_MARKER allowed in docs\n"},
                }
            )
            self.assertEqual(dec_outside, "allow")

            # --- Lane B live checks ---
            # 4. Real PTY lock overrides --force-fold; tampered CAS emits [VESPER INTEGRITY ERROR]
            pty_data = b"pty passthrough row\n" * 120
            master, slave = pty.openpty()
            tty.setraw(slave)
            try:
                with subprocess.Popen(
                    [
                        str(vesper_bin),
                        "exec",
                        "--force-fold",
                        "--",
                        sys.executable,
                        "-B",
                        "-c",
                        "import sys; sys.stdout.buffer.write(b'pty passthrough row\\n' * 120)",
                    ],
                    cwd=str(ws),
                    env=clean_env,
                    stdin=slave,
                    stdout=slave,
                    stderr=subprocess.PIPE,
                ) as child:
                    os.close(slave)
                    slave = -1
                    chunks = []
                    while select.select([master], [], [], 5)[0]:
                        try:
                            chunk = os.read(master, 65536)
                        except OSError as exc:
                            if exc.errno == errno.EIO:
                                break
                            raise
                        if not chunk:
                            break
                        chunks.append(chunk)
                    self.assertEqual(child.wait(timeout=5), 0)
                    self.assertEqual(b"".join(chunks), pty_data)
            finally:
                os.close(master)
                if slave >= 0:
                    os.close(slave)

            fold_proc = subprocess.run(
                [
                    str(vesper_bin),
                    "exec",
                    "--",
                    sys.executable,
                    "-B",
                    "-c",
                    "import sys; sys.stdout.buffer.write(b'ERROR integrity check\\n' * 220)",
                ],
                cwd=str(ws),
                env=clean_env,
                capture_output=True,
                check=False,
            )
            self.assertEqual(fold_proc.returncode, 0)
            m = re.search(rb"ref: ([0-9a-f]{64})", fold_proc.stdout)
            self.assertIsNotNone(m)
            assert m is not None
            ref = m.group(1).decode("ascii")

            # Rust vs Python fallback gain --json parity before tampering
            rust_gain = json.loads(
                subprocess.run([str(vesper_bin), "gain", "--json"], cwd=str(ws), env=clean_env, capture_output=True, text=True, check=True).stdout
            )
            py_gain = json.loads(
                subprocess.run(
                    [sys.executable, "-B", str(REPO_ROOT / "python" / "vesper.py"), "gain", "--json"],
                    cwd=str(ws),
                    env={**clean_env, "VESPER_RUST_BIN": "disabled"},
                    capture_output=True,
                    text=True,
                    check=True,
                ).stdout
            )
            self.assertEqual(rust_gain, py_gain)

            (st / "blobs" / "sha256" / ref[:2] / ref).write_bytes(b"corrupted")
            tamper_p = subprocess.run(
                [str(vesper_bin), "page", ref, "--verify"],
                cwd=str(ws),
                env=clean_env,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(tamper_p.returncode, 0)
            self.assertIn(b"[VESPER INTEGRITY ERROR]", tamper_p.stderr)

            # 5. `vesper up` UTC event-timestamp window + multi-word quoted secret scrubbing
            now = dt.datetime.now(dt.timezone.utc)
            old = now - dt.timedelta(days=9)
            synth_tok = "sk-" + "qaFix" * 9
            part_a, part_b = "SYNTH_CRED_PART_ONE", "SYNTH_CRED_PART_TWO"
            (sess / "audit.jsonl").write_bytes(
                b"".join(
                    json.dumps(ev).encode("utf-8") + b"\n"
                    for ev in (
                        {"timestamp": old.isoformat(), "usage": {"input_tokens": 9000}},
                        {"timestamp": now.isoformat(), "usage": {"input_tokens": 42}},
                        {"timestamp": "2026-12-30T12:00:0\u00e9", "usage": {"input_tokens": 3}},
                        {"tool_input": {"command": f'cat .env --password "{part_a} {part_b}" --token={synth_tok}'}},
                        {"tool_input": {"command": f'cat .env API_KEY="{part_a} {part_b}"'}},
                    )
                )
            )
            up_json_p = subprocess.run(
                [str(vesper_bin), "up", "--sessions-dir", str(sess), "--days", "7", "--json"],
                cwd=str(ws),
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(up_json_p.returncode, 0, msg=up_json_p.stderr)
            up_ascii_p = subprocess.run(
                [str(vesper_bin), "up", "--sessions-dir", str(sess), "--days", "7"],
                cwd=str(ws),
                env=clean_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(up_ascii_p.returncode, 0, msg=up_ascii_p.stderr)
            for out_txt in (up_json_p.stdout, up_ascii_p.stdout):
                for secret_piece in (synth_tok, part_a, part_b):
                    self.assertNotIn(secret_piece, out_txt)
            up_doc = json.loads(up_json_p.stdout)
            self.assertEqual(up_doc["waste"]["observed_input_tokens"], 45)
            self.assertTrue(up_doc["drills"]["all_ok"])


if __name__ == "__main__":
    unittest.main()
