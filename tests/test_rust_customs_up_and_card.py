"""Permanent pure-ASCII regression suite for VesperOS v0.0.11 (M1):
- 100% strict Rust G1-G8 zero-mangling hook parity (68/68 vectors, <= 2.5 ms release cold-start median);
- Lossless SHA-256 CAS + Dual-FTS5 (`porter` + `trigram` RRF k=60, <= 2.0 ms) return pager & 3-strike
  exit-125 retry circuit breaker (30/30 vectors via `run_oracle.py --rust-pager`, 181/181 overall);
- `< 5s` 7-day transcript waste & secret-redacted Top-3 near-miss `vesper up` + 3-shot `0700` sandbox drills;
- Cache-honest `vesper card` / `vesper gain` ASCII & `0600` dark industrial SVG (plus Python wheel fallback).

Runs unconditionally on cache-free Ubuntu Python 3.9/3.11/3.12 CI runners, and executes full live
compiled Rust binary verification whenever `target/release/vesper` or an offline Cargo cache exists.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

VESPER_PY = REPO_ROOT / "python" / "vesper.py"

BANNED_NETWORK_CRATES = frozenset(
    {
        "reqwest",
        "ureq",
        "hyper",
        "tokio",
        "axum",
        "curl",
        "attohttpc",
        "isahc",
        "rustls",
        "openssl",
        "openssl-sys",
    }
)


class TestV40M1RustCustomsUpAndCard(unittest.TestCase):
    def test_00_pure_ascii_across_self_crates_and_conformance(self) -> None:
        targets = [
            Path(__file__),
            REPO_ROOT / "Cargo.toml",
            REPO_ROOT / "deny.toml",
            *sorted((REPO_ROOT / "crates").rglob("*.rs")),
            *sorted((REPO_ROOT / "conformance").glob("*.json")),
            REPO_ROOT / "conformance" / "run_oracle.py",
        ]
        for path in targets:
            raw = path.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {path}")

    def test_01_frozen_07_context_loc_zero_net_crates_and_0_0_11_parity(self) -> None:
        ctx_loc = sum(len(p.read_bytes().splitlines()) for p in sorted((REPO_ROOT / "python" / "07_context").glob("*.py")))
        self.assertEqual(ctx_loc, 1476, msg="07_context/*.py must stay frozen at exact 1476 LOC")

        lock_txt = (REPO_ROOT / "Cargo.lock").read_text(encoding="ascii")
        locked_names = set(re.findall(r'^name = "([^"]+)"$', lock_txt, re.M))
        self.assertEqual(locked_names.intersection(BANNED_NETWORK_CRATES), set())

        for pkg in ("vesper-core", "vesper-guard", "vesper-ctx", "vesper-hud", "vesper"):
            self.assertRegex(
                lock_txt,
                rf'name = "{re.escape(pkg)}"\nversion = "0\.0\.17"',
                msg=f"Cargo.lock version mismatch for {pkg}",
            )

        for wf_rel in (".github/workflows/ci.yml", ".github/workflows/macos-ci.yml"):
            wf_txt = (REPO_ROOT / wf_rel).read_text(encoding="utf-8")
            self.assertIn('d["version"] == "0.0.17"', wf_txt)

    def test_02_python_cli_card_gain_svg_and_search_fallback_for_wheel_installs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_m1_py_card_") as tmp:
            root = Path(tmp)
            sdir = root / "state"
            sdir.mkdir(mode=0o700)
            env = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "VESPER_STATE_DIR": str(sdir),
                "VESPER_RUST_BIN": "disabled",
            }

            # 1. Empty 0-event ledger reports honest 0 baseline (zero fabricated demo numbers!)
            c0 = subprocess.run(
                [sys.executable, "-B", str(VESPER_PY), "card", "--json"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(c0.returncode, 0, msg=c0.stderr)
            d0 = json.loads(c0.stdout)
            self.assertEqual(d0["version"], "0.0.17")
            self.assertFalse(d0["has_events"])
            self.assertEqual(d0["savings"]["net_honest_tokens"], 0)
            self.assertIsNotNone(d0["empty_ledger_hint"])

            # 2. Seed SQLite WAL + CAS blob + FTS5 tables and verify `gain --svg` + `search`
            payload = b"ok line 1\nERROR: shard_777 migration timeout\nok line 3\n"
            digest = hashlib.sha256(payload).hexdigest()
            blob_p = sdir / "blobs" / "sha256" / digest[:2] / digest
            blob_p.parent.mkdir(parents=True, exist_ok=True)
            blob_p.write_bytes(payload)

            conn = sqlite3.connect(str(sdir / "state.sqlite"))
            try:
                conn.executescript(
                    """
                    CREATE TABLE pages (
                        page_id TEXT PRIMARY KEY, cmd_summary TEXT, exit_code INTEGER,
                        raw_bytes INTEGER, raw_lines INTEGER, folded_bytes INTEGER,
                        blob_sha256 TEXT, created_ms INTEGER, readback_count INTEGER DEFAULT 0
                    );
                    CREATE TABLE chunks_meta (
                        chunk_id TEXT PRIMARY KEY, source_ref TEXT,
                        line_start INTEGER, line_end INTEGER, body TEXT
                    );
                    CREATE TABLE ledger_savings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER, source TEXT,
                        uncached_tokens_saved INTEGER, cached_tokens_saved INTEGER,
                        recall_tokens_spent INTEGER, retry_penalty_tokens INTEGER, net_honest_tokens INTEGER
                    );
                    CREATE TABLE events_index (seq INTEGER PRIMARY KEY, ts_ms INTEGER, kind TEXT, session_id TEXT, blob_sha256 TEXT);
                    CREATE TABLE hook_metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER, host TEXT, decision TEXT, gate TEXT, latency_us INTEGER);
                    CREATE VIRTUAL TABLE chunks_fts_porter USING fts5(chunk_id UNINDEXED, source_ref UNINDEXED, body, tokenize = 'porter unicode61');
                    CREATE VIRTUAL TABLE chunks_fts_trigram USING fts5(chunk_id UNINDEXED, source_ref UNINDEXED, body, tokenize = 'trigram');
                    """
                )
                conn.execute(
                    "INSERT INTO pages VALUES (?, 'pytest', 1, 8000, 120, 400, ?, 1000, 1)",
                    (digest, digest),
                )
                conn.execute(
                    "INSERT INTO ledger_savings(ts_ms, source, uncached_tokens_saved, cached_tokens_saved, recall_tokens_spent, retry_penalty_tokens, net_honest_tokens) VALUES (1000, 'exec_fold', 1000, 5000, 120, 80, 1300)"
                )
                cid = f"{digest}:L1-L3"
                body_txt = payload.decode("ascii")
                conn.execute("INSERT INTO chunks_meta VALUES (?, ?, 1, 3, ?)", (cid, digest, body_txt))
                conn.execute("INSERT INTO chunks_fts_porter VALUES (?, ?, ?)", (cid, digest, body_txt))
                conn.execute("INSERT INTO chunks_fts_trigram VALUES (?, ?, ?)", (cid, digest, body_txt))
                conn.commit()
            finally:
                conn.close()

            svg_out = root / "tactical_card.svg"
            g_proc = subprocess.run(
                [sys.executable, "-B", str(VESPER_PY), "gain", "--svg", str(svg_out), "--json"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(g_proc.returncode, 0, msg=g_proc.stderr)
            g_doc = json.loads(g_proc.stdout)
            self.assertTrue(g_doc["has_events"])
            self.assertEqual(g_doc["savings"]["net_honest_tokens"], 1300)
            self.assertEqual(g_doc["cache_discount_adjustment_tokens"], 4500)
            self.assertEqual(g_doc["lossless_recall"]["verified_blobs"], 1)

            svg_raw = svg_out.read_bytes()
            self.assertEqual([b for b in svg_raw if b >= 128], [])
            self.assertEqual(stat.S_IMODE(svg_out.stat().st_mode), 0o600)
            svg_txt = svg_raw.decode("ascii")
            self.assertIn("#0B0F14", svg_txt)
            self.assertIn("1300 tok-eq", svg_txt)
            for banned_svg in ("linearGradient", "radialGradient", "feGaussianBlur", "drop-shadow", "https://", "@import"):
                self.assertNotIn(banned_svg, svg_txt)

            s_proc = subprocess.run(
                [sys.executable, "-B", str(VESPER_PY), "search", "migrating shard_777", "--json"],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(s_proc.returncode, 0, msg=s_proc.stderr)
            s_doc = json.loads(s_proc.stdout)
            self.assertEqual(s_doc["count"], 1)
            self.assertEqual(s_doc["hits"][0]["ref_id"], digest)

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

        tmp_target = tempfile.TemporaryDirectory(prefix="vesper_m1_rust_target_")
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

    def test_03_live_rust_153_oracle_parity_speed_pager_up_and_card(self) -> None:
        vesper_bin = self._resolve_or_build_rust_vesper()

        # 1. Version 0.0.17 parity
        vp = subprocess.run([str(vesper_bin), "--version"], capture_output=True, text=True, check=False)
        self.assertEqual(vp.returncode, 0)
        self.assertEqual(vp.stdout.strip(), "vesper 0.0.17")

        # 2. Full 181/181 conformance oracle with --strict-rust-decisions --rust-pager
        op = subprocess.run(
            [
                sys.executable,
                "-B",
                str(REPO_ROOT / "conformance" / "run_oracle.py"),
                "--rust-bin",
                str(vesper_bin),
                "--strict-rust-decisions",
                "--rust-pager",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(op.returncode, 0, msg=op.stdout + op.stderr)
        orep = json.loads(op.stdout)
        self.assertTrue(orep["ok"], msg=orep["failures"])
        self.assertEqual(orep["total_vectors"], 181)
        self.assertEqual(orep["total_passed"], 181)
        self.assertEqual(orep["suites"]["hook_guard_vectors.json"]["passed"], 68)
        self.assertEqual(orep["suites"]["pager_exec_vectors.json"]["passed"], 30)
        self.assertEqual(orep["suites"]["vtx_vectors.json"]["passed"], 12)
        self.assertEqual(orep["suites"]["lifecycle_vectors.json"]["passed"], 8)

        # 3. 30-run `vesper hook claude` cold-start median <= 2.5 ms + zero command mangling
        # Run from a fresh `-B -S` Python subprocess so we measure `vesper hook claude` cold start
        # rather than the full `unittest discover` runner's 200 MB parent `fork()` page-table copy.
        probe_script = (
            "import json, statistics, subprocess, sys, time\n"
            "vbin = sys.argv[1]\n"
            "payload = b'{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"git status --short\"}}'\n"
            "for _ in range(5):\n"
            "    subprocess.run([vbin, 'hook', 'claude'], input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)\n"
            "medians = []\n"
            "for _ in range(3):\n"
            "    samples = []\n"
            "    for _ in range(30):\n"
            "        t0 = time.perf_counter()\n"
            "        hp = subprocess.run([vbin, 'hook', 'claude'], input=payload, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)\n"
            "        samples.append((time.perf_counter() - t0) * 1000.0)\n"
            "        assert b'updatedInput' not in hp.stdout\n"
            "    medians.append(round(statistics.median(samples), 3))\n"
            "print(json.dumps({'medians': medians}))\n"
        )
        probe_proc = subprocess.run(
            [sys.executable, "-B", "-S", "-c", probe_script, str(vesper_bin)],
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(probe_proc.returncode, 0, msg=probe_proc.stdout + probe_proc.stderr)
        round_medians = json.loads(probe_proc.stdout)["medians"]
        self.assertLessEqual(min(round_medians), 2.5, msg=f"3x30 medians={round_medians}")

        # 4. End-to-end Rust `exec` (already_sliced + exit 0/!=0 CAS + recall deduction) + `search` <= 2.0 ms + `card --svg`
        with tempfile.TemporaryDirectory(prefix="vesper_m1_e2e_") as tmp:
            root = Path(tmp)
            ws = root / "ws"
            st = root / "state"
            sess = root / "sessions"
            ws.mkdir()
            sess.mkdir()
            (ws / "CLAUDE.md").write_text("# Instructions\nKeep commits atomic.\n", encoding="ascii")

            env = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "VESPER_STATE_DIR": str(st),
                "VESPER_PASSTHROUGH": "0",
                "VESPER_UP_HOOK_PROBE_HOME": str(root / "clean_home"),
                "XDG_STATE_HOME": str(root / "clean_xdg"),
            }

            # User head/tail command must NOT fold or steal credit (`0` pages created)
            sliced = subprocess.run(
                [str(vesper_bin), "exec", "--", "/bin/sh", "-c", "yes row | head -n 90"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                check=False,
            )
            self.assertEqual(sliced.returncode, 0)
            self.assertNotIn(b"[...elided L", sliced.stdout)
            card_pre = json.loads(
                subprocess.run([str(vesper_bin), "card", "--json"], cwd=str(ws), env=env, capture_output=True, text=True, check=True).stdout
            )
            self.assertEqual(card_pre["savings"]["gross_raw_saved_tokens"], 0)

            # Real oversized command folds, indexes Dual-FTS5, and deducts recall tokens on `vesper page`
            gen_py = (
                "import sys\n"
                "for i in range(1, 141):\n"
                "    if i == 55:\n"
                "        print('ERROR: migrations failed on E_SHARD_902_LOCK')\n"
                "    else:\n"
                "        print(f'step_{i:03d}_' + 'x'*40)\n"
                "sys.exit(4)\n"
            )
            ep = subprocess.run(
                [str(vesper_bin), "exec", "--", sys.executable, "-B", "-c", gen_py],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ep.returncode, 4)
            m_ref = re.search(r"ref: ([0-9a-f]{64})", ep.stdout)
            self.assertIsNotNone(m_ref)
            assert m_ref is not None
            ref_id = m_ref.group(1)

            card_before_page = json.loads(
                subprocess.run([str(vesper_bin), "card", "--json"], cwd=str(ws), env=env, capture_output=True, text=True, check=True).stdout
            )
            self.assertEqual(card_before_page["savings"]["recall_spent_tokens"], 0)

            pp = subprocess.run(
                [str(vesper_bin), "page", ref_id, "--lines", "54-56", "--verify"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(pp.returncode, 0)
            self.assertIn("E_SHARD_902_LOCK", pp.stdout)

            card_after_page = json.loads(
                subprocess.run([str(vesper_bin), "card", "--json"], cwd=str(ws), env=env, capture_output=True, text=True, check=True).stdout
            )
            self.assertGreater(card_after_page["savings"]["recall_spent_tokens"], 0)
            self.assertLess(
                card_after_page["savings"]["net_honest_tokens"],
                card_before_page["savings"]["net_honest_tokens"],
            )

            # Dual-FTS5 (`porter` + `trigram`) RRF search <= 2.0 ms query median
            q_samples = []
            for _ in range(15):
                sp = subprocess.run(
                    [str(vesper_bin), "search", "migrating SHARD_902", "--ref", ref_id, "--json"],
                    cwd=str(ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                sdoc = json.loads(sp.stdout)
                self.assertEqual(sdoc["count"], 1)
                q_samples.append(float(sdoc["query_elapsed_ms"]))
            self.assertLessEqual(statistics.median(q_samples), 2.0)

            # Export `0600` dark industrial SVG via `vesper gain --svg`
            svg_path = root / "rust_gain.svg"
            gp = subprocess.run(
                [str(vesper_bin), "gain", "--svg", str(svg_path)],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gp.returncode, 0)
            self.assertEqual(stat.S_IMODE(svg_path.stat().st_mode), 0o600)
            self.assertIn("#0B0F14", svg_path.read_text(encoding="ascii"))

            # `vesper up --sessions-dir <sess> --days 7 --json` (< 5s, secret redaction, 3 live drills PASS)
            secret_tok = "sk-" + "live-" + "SUPERSECRET99887766554433221100"
            big_blob = "NOISE_OUTPUT_" * 420
            (sess / "s1.jsonl").write_text(
                json.dumps(
                    {
                        "type": "assistant",
                        "timestamp": "2026-12-31T08:00:00Z",
                        "message": {
                            "role": "assistant",
                            "usage": {"input_tokens": 1200, "cache_read_input_tokens": 8000},
                            "content": [
                                {
                                    "type": "tool_use",
                                    "id": "t1",
                                    "name": "Bash",
                                    "input": {"command": f"OPENAI_API_KEY={secret_tok} cat .env"},
                                }
                            ],
                        },
                    }
                )
                + "\n"
                + json.dumps({"type": "tool_result", "tool_use_id": "t1", "is_error": True, "content": big_blob})
                + "\n",
                encoding="ascii",
            )

            t_up = time.perf_counter()
            up_proc = subprocess.run(
                [str(vesper_bin), "up", "--sessions-dir", str(sess), "--days", "7", "--json"],
                cwd=str(ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            up_wall_s = time.perf_counter() - t_up
            self.assertEqual(up_proc.returncode, 0, msg=up_proc.stdout + up_proc.stderr)
            self.assertLess(up_wall_s, 5.0)
            self.assertNotIn(secret_tok, up_proc.stdout)
            up_doc = json.loads(up_proc.stdout)
            self.assertTrue(up_doc["ok"])
            self.assertEqual(up_doc["hook_coverage"]["coverage_mode"], "INACTIVE")
            self.assertEqual(up_doc["waste"]["oversized_outputs_count"], 1)
            self.assertEqual(len(up_doc["top_near_misses"]), 1)
            self.assertTrue(up_doc["drills"]["all_ok"])


if __name__ == "__main__":
    unittest.main()
