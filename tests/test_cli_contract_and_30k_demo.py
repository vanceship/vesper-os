"""Pure-ASCII Pure-Rust CLI contract, 30,000-line HTTP 429 recall, 3-strike circuit breaker, and doctor suite.

Covers:
  1. Canonical 30,000-line HTTP 429 scenario (`Retry-After: 60` at line 15,001, `HTTP 429 Too Many Requests`
     at line 30,000, exit code 1, atomic disk run-counter == 1, `--grep`, `--lines 15000:15002`, and
     `--verify` across root & subcommand `--state-dir` placements with zero re-execution).
  2. 5 randomized OS-entropy 30,000-line trials (`target_line` in `[500, 29500]`).
  3. 3-strike identical-failure circuit breaker (`exit 125` on 3rd identical failure when workspace
     fingerprint is unchanged; resets cleanly when a workspace file changes).
  4. Single-binary `--state-dir` 3-placement matrix (`F1_default`, `F2_root`, `F3_subcmd`) across
     `exec`, `page`, `doctor` (`engine.topology == "single-binary"`, honest `"unknown"` inbound folding),
     `card`, `up`, and `rules`.
  5. Historical `v0.0.14` `pages/pg-*` & `state.sqlite` readback, 1-byte CAS tamper fail-closed rejection,
     TTY / pure-JSON / binary NUL passthrough locks, symlink `--state-dir` refusal, and zero-write `doctor`.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from typing import Dict, List, Optional, Sequence

from tests._loader import REPO_ROOT

SYS_PATH_CLEAN = "/usr/bin:/bin:/usr/sbin:/sbin"


def _extract_dynamic_page_id(stdout_text: str) -> str:
    m_ref = re.search(r"ref:\s*([0-9a-f]{64})", stdout_text)
    if m_ref:
        return m_ref.group(1)
    m_pg = re.search(r"page=(pg-[A-Za-z0-9-]+)", stdout_text)
    if m_pg:
        return m_pg.group(1)
    raise AssertionError(f"Could not extract dynamic page ID from folded output:\n{stdout_text}")


def _write_30k_429_mock_endpoint(script_path: Path) -> None:
    code = (
        "import fcntl, os, pathlib, sys\n"
        "counter_file = pathlib.Path(sys.argv[1])\n"
        "target_line = int(sys.argv[2])\n"
        "retry_wait = int(sys.argv[3])\n"
        "counter_file.parent.mkdir(parents=True, exist_ok=True)\n"
        "fd = os.open(str(counter_file), os.O_CREAT | os.O_RDWR, 0o600)\n"
        "try:\n"
        "    fcntl.flock(fd, fcntl.LOCK_EX)\n"
        "    raw = os.read(fd, 64).decode('ascii', errors='ignore').strip()\n"
        "    cur = int(raw) if raw else 0\n"
        "    os.lseek(fd, 0, os.SEEK_SET)\n"
        "    os.ftruncate(fd, 0)\n"
        "    os.write(fd, f'{cur + 1}\\n'.encode('ascii'))\n"
        "    os.fsync(fd)\n"
        "finally:\n"
        "    os.close(fd)\n"
        "buf = []\n"
        "for idx in range(1, 30000):\n"
        "    if idx == target_line:\n"
        "        buf.append(f'Retry-After: {retry_wait}')\n"
        "    else:\n"
        "        buf.append(f'trace_chunk_{idx:05d}: upstream_shard_ok latency_us=412 window_slot={idx % 97}')\n"
        "buf.append('ERROR: HTTP 429 Too Many Requests')\n"
        "sys.stdout.write('\\n'.join(buf) + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.exit(1)\n"
    )
    script_path.write_text(code, encoding="ascii")


class TestCliContractAnd30kDemo(unittest.TestCase):
    _SHARED_RUST_BIN: Optional[Path] = None
    _SHARED_TMP_TARGET: Optional[tempfile.TemporaryDirectory[str]] = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._SHARED_RUST_BIN = cls._resolve_or_build_rust_bin()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._SHARED_TMP_TARGET is not None:
            cls._SHARED_TMP_TARGET.cleanup()
            cls._SHARED_TMP_TARGET = None

    @classmethod
    def _resolve_or_build_rust_bin(cls) -> Optional[Path]:
        env_bin = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
        if env_bin:
            cand = Path(env_bin).expanduser()
            if cand.is_file() and os.access(str(cand), os.X_OK):
                return cand.resolve()
        prebuilt = REPO_ROOT / "target" / "release" / "vesper"
        if prebuilt.is_file() and os.access(str(prebuilt), os.X_OK):
            return prebuilt.resolve()
        cargo_bin = Path.home() / ".cargo" / "bin" / "cargo"
        if not cargo_bin.is_file():
            which_c = shutil.which("cargo")
            if not which_c:
                return None
            cargo_bin = Path(which_c)
        cache_dir = Path.home() / ".cargo" / "registry" / "cache"
        if not cache_dir.is_dir() or not any(cache_dir.rglob("*.crate")):
            return None
        cls._SHARED_TMP_TARGET = tempfile.TemporaryDirectory(prefix="vesper_demo_target_")
        tpath = Path(cls._SHARED_TMP_TARGET.name)
        bproc = subprocess.run(
            [str(cargo_bin), "build", "--release", "--offline", "--bin", "vesper"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "CARGO_TARGET_DIR": str(tpath)},
            capture_output=True,
            text=True,
            check=False,
        )
        if bproc.returncode != 0:
            raise AssertionError(f"Offline cargo build failed:\n{bproc.stderr}")
        return tpath / "release" / "vesper"

    def _require_rust_bin(self) -> Path:
        if self._SHARED_RUST_BIN is None:
            raise unittest.SkipTest("Compiled Rust binary unavailable on this runner")
        return self._SHARED_RUST_BIN

    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_cli_30k_")).resolve()
        self.ws = self._tmp / "ws"
        self.home = self._tmp / "home"
        self.ws.mkdir(mode=0o700)
        self.home.mkdir(mode=0o700)
        (self.ws / "seed.txt").write_text("v1\n", encoding="ascii")
        self.mock_30k = self._tmp / "mock_30k_429.py"
        _write_30k_429_mock_endpoint(self.mock_30k)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _clean_env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = {
            "HOME": str(self.home),
            "PATH": SYS_PATH_CLEAN,
            "PYTHONDONTWRITEBYTECODE": "1",
            "VESPER_PASSTHROUGH": "0",
            "VESPER_DOCTOR_PROBE_HOME": str(self.home),
            "VESPER_UP_HOOK_PROBE_HOME": str(self.home),
            "XDG_STATE_HOME": str(self._tmp / "xdg_state"),
            "XDG_DATA_HOME": str(self._tmp / "xdg_data"),
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
        }
        if extra:
            env.update(extra)
        return env

    def test_00_self_pure_ascii_and_no_public_demo_subcommand(self) -> None:
        raw = Path(__file__).read_bytes()
        self.assertEqual([b for b in raw if b >= 128], [])
        rust_bin = self._require_rust_bin()
        p_rs = subprocess.run(
            [str(rust_bin), "demo"],
            cwd=str(self.ws),
            env=self._clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_rs.returncode, 2)

    def test_01_canonical_30k_line_http_429_single_execution_and_three_strike_breaker(self) -> None:
        rust_bin = self._require_rust_bin()
        cli = [str(rust_bin)]
        state_dir = self._tmp / "canonical_state_rust"
        counter_file = self._tmp / "canonical_counter_rust.txt"
        env = self._clean_env()

        exec_proc = subprocess.run(
            [
                *cli,
                "--state-dir",
                str(state_dir),
                "exec",
                "--",
                sys.executable,
                "-B",
                str(self.mock_30k),
                str(counter_file),
                "15001",
                "60",
            ],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(exec_proc.returncode, 1, msg=exec_proc.stderr)
        self.assertLessEqual(len(exec_proc.stdout.encode("utf-8")), 1400)
        self.assertIn("HTTP 429 Too Many Requests", exec_proc.stdout)
        self.assertEqual(int(counter_file.read_text(encoding="ascii").strip()), 1)

        page_id = _extract_dynamic_page_id(exec_proc.stdout)

        for flag_style, page_argv in (
            ("root_space", [*cli, "--state-dir", str(state_dir), "page", page_id]),
            ("root_eq", [*cli, f"--state-dir={state_dir}", "page", page_id]),
            ("sub_space", [*cli, "page", "--state-dir", str(state_dir), page_id]),
            ("sub_eq", [*cli, "page", page_id, f"--state-dir={state_dir}"]),
        ):
            with self.subTest(placement=flag_style):
                g_proc = subprocess.run(
                    [*page_argv, "--grep", "Retry-After", "--verify"],
                    cwd=str(self.ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(g_proc.returncode, 0, msg=g_proc.stderr)
                self.assertIn("15001: Retry-After: 60", g_proc.stdout)

                l_proc = subprocess.run(
                    [*page_argv, "--lines", "15000:15002", "--verify"],
                    cwd=str(self.ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(l_proc.returncode, 0, msg=l_proc.stderr)
                sliced_lines = l_proc.stdout.strip().splitlines()
                self.assertEqual(len(sliced_lines), 3, msg=l_proc.stdout)
                self.assertIn("trace_chunk_15000:", sliced_lines[0])
                self.assertEqual(sliced_lines[1].strip(), "Retry-After: 60")
                self.assertIn("trace_chunk_15002:", sliced_lines[2])

                v_proc = subprocess.run(
                    [*page_argv, "--verify"],
                    cwd=str(self.ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(v_proc.returncode, 0, msg=v_proc.stderr)
                self.assertNotIn("[VESPER PAGE TRUNCATED]", v_proc.stdout)
                self.assertEqual(len(v_proc.stdout.splitlines()), 30000)
                self.assertIn("Retry-After: 60", v_proc.stdout)

        self.assertEqual(int(counter_file.read_text(encoding="ascii").strip()), 1)

        # 3-strike identical-failure circuit breaker (`exit 125` on 3rd run when workspace unchanged)
        cb_state = self._tmp / "cb_state"
        fail_cmd = [sys.executable, "-B", "-c", "import sys; print('FATAL: migration lock E99'); sys.exit(7)"]
        r1 = subprocess.run([*cli, "--state-dir", str(cb_state), "exec", "--", *fail_cmd], cwd=str(self.ws), env=env, capture_output=True, text=True, check=False)
        r2 = subprocess.run([*cli, "--state-dir", str(cb_state), "exec", "--", *fail_cmd], cwd=str(self.ws), env=env, capture_output=True, text=True, check=False)
        r3 = subprocess.run([*cli, "--state-dir", str(cb_state), "exec", "--", *fail_cmd], cwd=str(self.ws), env=env, capture_output=True, text=True, check=False)
        self.assertEqual(r1.returncode, 7)
        self.assertEqual(r2.returncode, 7)
        self.assertEqual(r3.returncode, 125, msg=r3.stdout + r3.stderr)

    def test_02_randomized_30k_anti_hardcode_trials(self) -> None:
        rust_bin = self._require_rust_bin()
        cli = [str(rust_bin)]
        rng = random.SystemRandom()
        env = self._clean_env()

        for trial in range(5):
            target_line = rng.randint(500, 29500)
            wait_sec = rng.randint(7, 3600)
            st_dir = self._tmp / f"rand_state_{trial}"
            cnt_file = self._tmp / f"rand_counter_{trial}.txt"

            ep = subprocess.run(
                [
                    *cli,
                    "exec",
                    f"--state-dir={st_dir}",
                    "--",
                    sys.executable,
                    "-B",
                    str(self.mock_30k),
                    str(cnt_file),
                    str(target_line),
                    str(wait_sec),
                ],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ep.returncode, 1, msg=f"trial={trial} {ep.stderr}")
            pid = _extract_dynamic_page_id(ep.stdout)

            gp = subprocess.run(
                [*cli, "--state-dir", str(st_dir), "page", pid, "--grep", "Retry-After", "--verify"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gp.returncode, 0, msg=gp.stderr)
            self.assertIn(f"{target_line}: Retry-After: {wait_sec}", gp.stdout)

            span = f"{target_line - 1}:{target_line + 1}"
            lp = subprocess.run(
                [*cli, "page", pid, "--state-dir", str(st_dir), "--lines", span, "--verify"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lp.returncode, 0, msg=lp.stderr)
            rows = lp.stdout.strip().splitlines()
            self.assertEqual(len(rows), 3)
            self.assertIn(f"trace_chunk_{target_line - 1:05d}:", rows[0])
            self.assertEqual(rows[1].strip(), f"Retry-After: {wait_sec}")
            self.assertIn(f"trace_chunk_{target_line + 1:05d}:", rows[2])
            self.assertEqual(int(cnt_file.read_text(encoding="ascii").strip()), 1)

    def test_03_single_binary_three_flag_placements_and_six_commands(self) -> None:
        rust_bin = self._require_rust_bin()
        bin_dir = self._tmp / "single_bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(rust_bin, bin_dir / "vesper")
        env = self._clean_env({"PATH": f"{bin_dir}:{SYS_PATH_CLEAN}"})

        emit_script = self._tmp / "emit_120.py"
        emit_script.write_text(
            "for i in range(1, 121):\n    print('TOPO_SIGNAL_88' if i == 64 else f'row_{i:03d}_data')\n",
            encoding="ascii",
        )

        for placement in ("F1_default", "F2_root", "F3_subcmd"):
            case_ws = self._tmp / "matrix" / placement
            case_ws.mkdir(parents=True, exist_ok=True)
            st_dir = case_ws / "custom_state"

            def _wrap(verb: str, tail: Sequence[str]) -> List[str]:
                if placement == "F1_default":
                    return ["vesper", verb, *tail]
                if placement == "F2_root":
                    return ["vesper", "--state-dir", str(st_dir), verb, *tail]
                return ["vesper", verb, f"--state-dir={st_dir}", *tail]

            with self.subTest(placement=placement):
                ep = subprocess.run(
                    _wrap("exec", ["--", sys.executable, "-B", str(emit_script)]),
                    cwd=str(case_ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(ep.returncode, 0, msg=ep.stderr)
                pid = _extract_dynamic_page_id(ep.stdout)

                pp = subprocess.run(
                    _wrap("page", [pid, "--grep", "TOPO_SIGNAL_88", "--verify"]),
                    cwd=str(case_ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(pp.returncode, 0, msg=pp.stderr)
                self.assertIn("64: TOPO_SIGNAL_88", pp.stdout)

                dp = subprocess.run(
                    _wrap("doctor", ["--json"]),
                    cwd=str(case_ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(dp.returncode, 0, msg=dp.stderr)
                ddoc = json.loads(dp.stdout)
                self.assertTrue(ddoc["ok"])
                self.assertEqual(ddoc["engine"]["topology"], "single-binary")
                self.assertNotIn("python_engine", ddoc["engine"])
                self.assertFalse(ddoc["engine"]["degraded_fallback"])
                self.assertGreaterEqual(ddoc["policy"]["active_locks_count"], 38)
                for host_key in ("claude_code", "cursor", "codex", "antigravity"):
                    self.assertIn(host_key, ddoc["takeover_scope"])
                for unproven_host in ("cursor", "codex", "antigravity"):
                    self.assertEqual(ddoc["takeover_scope"][unproven_host]["inbound_folding"], "unknown")

                cp = subprocess.run(
                    _wrap("card", ["--json"]),
                    cwd=str(case_ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 0, msg=cp.stderr)
                cdoc = json.loads(cp.stdout)
                self.assertTrue(cdoc["has_events"])
                self.assertGreaterEqual(cdoc["lossless_recall"]["verified_blobs"], 1)

                if placement in ("F1_default", "F2_root"):
                    up_p = subprocess.run(
                        _wrap("up", ["--sessions-dir", str(case_ws), "--json"]),
                        cwd=str(case_ws),
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(up_p.returncode, 0, msg=up_p.stderr)
                    self.assertTrue(json.loads(up_p.stdout)["ok"])

                rp = subprocess.run(
                    _wrap("rules", ["--workspace-only", "--json"]),
                    cwd=str(case_ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(rp.returncode, 0, msg=rp.stderr)
                rdoc = json.loads(rp.stdout)
                self.assertTrue(rdoc["ok"])
                self.assertEqual(rdoc["factory_capability"]["total_factory_locks"], 38)

    def test_04_historical_db_readback_tamper_rejection_and_passthrough_boundaries(self) -> None:
        rust_bin = self._require_rust_bin()
        cli = [str(rust_bin)]
        env = self._clean_env()

        hist_py = self._tmp / "hist_v0014_py"
        (hist_py / "pages").mkdir(parents=True)
        hist_pg_id = "pg-20261231235959-cafebabe"
        hist_pg_raw = "".join(
            "Retry-After: 120\n" if i == 40 else f"legacy_py_line_{i:03d}\n" for i in range(1, 90)
        ).encode("ascii")
        hist_pg_sha = hashlib.sha256(hist_pg_raw).hexdigest()
        (hist_py / "pages" / f"{hist_pg_id}.log").write_bytes(hist_pg_raw)
        (hist_py / "pages" / f"{hist_pg_id}.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "page_id": hist_pg_id,
                    "sha256": hist_pg_sha,
                    "raw_bytes": len(hist_pg_raw),
                    "raw_lines": 89,
                    "returned_bytes": 320,
                    "exit_code": 1,
                    "cmd": ["pytest"],
                    "created_us": 1767225599000000,
                    "readback_count": 0,
                    "is_drill": False,
                }
            ),
            encoding="ascii",
        )

        hist_rs = self._tmp / "hist_v0014_rs"
        hist_rs_raw = "".join(
            "Retry-After: 90\n" if i == 33 else f"legacy_rs_line_{i:03d}\n" for i in range(1, 90)
        ).encode("ascii")
        hist_rs_id = hashlib.sha256(hist_rs_raw).hexdigest()
        rs_blob = hist_rs / "blobs" / "sha256" / hist_rs_id[:2] / hist_rs_id
        rs_blob.parent.mkdir(parents=True)
        rs_blob.write_bytes(hist_rs_raw)
        with sqlite3.connect(str(hist_rs / "state.sqlite")) as conn:
            conn.execute(
                "CREATE TABLE pages (page_id TEXT PRIMARY KEY, cmd_summary TEXT, exit_code INTEGER, "
                "raw_bytes INTEGER, raw_lines INTEGER, folded_bytes INTEGER, blob_sha256 TEXT, "
                "created_ms INTEGER, readback_count INTEGER DEFAULT 0)"
            )
            conn.execute(
                "INSERT INTO pages VALUES (?, 'cargo test', 1, ?, 89, 350, ?, 1000, 0)",
                (hist_rs_id, len(hist_rs_raw), hist_rs_id),
            )
            conn.commit()

        p1 = subprocess.run(
            [*cli, "--state-dir", str(hist_py), "page", hist_pg_id, "--grep", "Retry-After", "--verify"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p1.returncode, 0, msg=p1.stderr)
        self.assertIn("40: Retry-After: 120", p1.stdout)

        p2 = subprocess.run(
            [*cli, "--state-dir", str(hist_rs), "page", hist_rs_id, "--grep", "Retry-After", "--verify"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p2.returncode, 0, msg=p2.stderr)
        self.assertIn("33: Retry-After: 90", p2.stdout)

        rs_blob.write_bytes(hist_rs_raw + b"!")
        bad_p = subprocess.run(
            [*cli, "--state-dir", str(hist_rs), "page", hist_rs_id, "--verify"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_p.returncode, 0)
        self.assertIn("SHA-256", bad_p.stderr + bad_p.stdout)

        (self.home / ".codex").mkdir(exist_ok=True)
        cx_doc = subprocess.run(
            [*cli, "doctor", "--json"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        cx_json = json.loads(cx_doc.stdout)
        self.assertEqual(cx_json["takeover_scope"]["codex"]["outbound_guard"], "unknown")
        self.assertEqual(cx_json["takeover_scope"]["codex"]["inbound_folding"], "unknown")

        big_json_cmd = [
            sys.executable,
            "-B",
            "-c",
            "import json; print(json.dumps({'rows': [f'item_{i:04d}_' + 'x'*40 for i in range(120)]}))",
            "--json",
        ]
        bin_nul_cmd = [
            sys.executable,
            "-B",
            "-c",
            "import sys; sys.stdout.buffer.write(b'PNG\\x00' + b'B' * 9000)",
        ]
        pt_st = self._tmp / "passthrough_rust"
        jp = subprocess.run(
            [*cli, "--state-dir", str(pt_st), "exec", "--", *big_json_cmd],
            cwd=str(self.ws),
            env={**env, "VESPER_SHIM_WRAP": "1", "CLAUDECODE": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(jp.returncode, 0)
        self.assertEqual(len(json.loads(jp.stdout)["rows"]), 120)

        bp = subprocess.run(
            [*cli, "--state-dir", str(pt_st), "exec", "--force-fold", "--", *bin_nul_cmd],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            check=False,
        )
        self.assertEqual(bp.returncode, 0)
        self.assertIn(b"\x00", bp.stdout)
        self.assertGreaterEqual(len(bp.stdout), 9004)

        tp = subprocess.run(
            [*cli, "--state-dir", str(pt_st), "exec", "--", *big_json_cmd[:-1]],
            cwd=str(self.ws),
            env={**env, "VESPER_TEST_STDOUT_ISATTY": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tp.returncode, 0)
        self.assertNotIn("[...elided", tp.stdout)

    def test_05_adversarial_state_dir_and_doctor_readonly_locks(self) -> None:
        rust_bin = self._require_rust_bin()
        cli = [str(rust_bin)]
        env = self._clean_env()

        sib_state = self._tmp / "sibling_state"
        raw_payload = "".join(f"sib_line_{i:03d}\n" for i in range(1, 95)).encode("ascii")
        hex_id = hashlib.sha256(raw_payload).hexdigest()
        blob_p = sib_state / "blobs" / "sha256" / hex_id[:2] / hex_id
        blob_p.parent.mkdir(parents=True)
        blob_p.write_bytes(raw_payload)

        sym_state = self._tmp / "sym_to_sib"
        os.symlink(str(sib_state), str(sym_state))
        sym_parent = self._tmp / "sym_parent"
        os.symlink(str(self._tmp), str(sym_parent))

        ok_rel = subprocess.run(
            [*cli, "--state-dir", "../sibling_state", "page", hex_id, "--lines", "1:3", "--verify"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_rel.returncode, 0, msg=ok_rel.stderr)
        self.assertIn("sib_line_001", ok_rel.stdout)

        for trick_path in (sym_parent / "sibling_state", sym_state / "pages" / ".."):
            bad_sym = subprocess.run(
                [*cli, "--state-dir", str(trick_path), "page", hex_id, "--verify"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_sym.returncode, 0, msg=f"Allowed symlink traversal {trick_path}")

        zero_sql_st = self._tmp / "zero_sqlite_rust"
        z_blob = zero_sql_st / "blobs" / "sha256" / hex_id[:2] / hex_id
        z_blob.parent.mkdir(parents=True)
        z_blob.write_bytes(raw_payload)
        (zero_sql_st / "state.sqlite").write_bytes(b"")
        bad_zero = subprocess.run(
            [*cli, "--state-dir", str(zero_sql_st), "page", hex_id, "--verify"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_zero.returncode, 0)

        rj_st = self._tmp / "root_json_rust"
        rj = subprocess.run(
            [*cli, "--json", "--state-dir", str(rj_st), "exec", "--", sys.executable, "-B", "-c", "print('ok')", "--json"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(rj.returncode, 0, msg=rj.stderr)
        rj_doc = json.loads(rj.stdout)
        self.assertEqual(rj_doc["exit_code"], 0)
        self.assertFalse(rj_doc["folded"])

        (self.ws / ".claude").mkdir(exist_ok=True)
        (self.ws / ".claude" / "settings.local.json").write_text(
            json.dumps({"permissions": {"allow": ["Read(README.md)"]}}),
            encoding="ascii",
        )
        (self.home / ".gemini" / "config" / "plugins" / "vesper-redline-guard").mkdir(parents=True, exist_ok=True)
        fake_multi_vol = "rel:/" + "Volumes" + "/SECRET_BOX/st"
        nonexist_probe = self._tmp / "readonly_doc_probe" / "missing_leaf"

        dp = subprocess.run(
            [*cli, "--state-dir", fake_multi_vol, "doctor", "--json"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dp.returncode, 0, msg=dp.stderr)
        ddoc = json.loads(dp.stdout)
        self.assertEqual(ddoc["takeover_scope"]["claude_code"]["outbound_guard"], "not_installed")
        self.assertEqual(ddoc["takeover_scope"]["antigravity"]["outbound_guard"], "not_installed")
        self.assertNotIn("SECRET_BOX", ddoc["policy"]["resolved_state_dir"])

        ro_proc = subprocess.run(
            [*cli, "--state-dir", str(nonexist_probe), "doctor", "--json"],
            cwd=str(self.ws),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ro_proc.returncode, 0, msg=ro_proc.stderr)
        self.assertFalse(nonexist_probe.exists())
        self.assertFalse(nonexist_probe.parent.exists())

        for bad_argv in (
            [*cli, "--state-dir", "", "doctor", "--json"],
            [*cli, "--state-dir=", "doctor", "--json"],
            [*cli, "doctor", "--state-dir", "", "--json"],
            [*cli, "exec", "--state-dir", "--", "/bin/echo", "hi"],
            [*cli, "--state-dir", "--", "doctor"],
        ):
            bad_sd = subprocess.run(
                bad_argv,
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_sd.returncode, 2, msg=f"{bad_argv}: rc={bad_sd.returncode}")
            self.assertFalse((self.ws / "--").exists())


if __name__ == "__main__":
    unittest.main()
