"""Permanent pure-ASCII CLI contract, 4-topology routing, and 30,000-line HTTP 429 regression suite.

Locks the VesperOS v0.0.15 cross-engine CLI contract without introducing any public `vesper demo` verb:
  1. Test 1 (Canonical 30,000-line HTTP 429 scenario): local mock endpoint writes 30,000 lines with
     `Retry-After: 60` at line 15001 and `HTTP 429 Too Many Requests` at line 30000, exits with code 1,
     and atomically increments an independent disk counter file. Verifies folded output, exit code 1,
     dynamic page ID extraction, `--grep Retry-After`, `--lines 15000:15002`, and `--verify` across
     root & subcommand `--state-dir` (`space` and `=`), across Rust <-> Python backends, and asserts
     the independent counter file equals exact `1` (zero re-execution).
  2. Test 2 (Anti-hardcode OS-entropy randomized trials): runs 5 randomized 30,000-line trials with
     randomly chosen target lines in `[500, 29500]` and random `Retry-After: <wait>` values, verifying
     `--grep`, `--lines <L-1>:<L+1>`, `--verify`, exit code `1`, and `counter == 1` every time.
  3. Test 3 (4-Topology x 3-Flag matrix, historical v0.0.14 DB read-back, corrupt/wrong-DB fail-closed
     rejection, broken `VESPER_RUST_BIN` upgrade fallback, honest `doctor` introspection with `"unknown"`
     for unproven host inbound replacement, and TTY / pure-JSON / binary passthrough boundaries).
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
from typing import Dict, List, Optional, Sequence, Tuple

from tests._loader import REPO_ROOT, load_vesper_module

VESPER_PY = REPO_ROOT / "python" / "vesper.py"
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
    """Write a standalone zero-network 30,000-line HTTP 429 mock endpoint with atomic run counter."""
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
    _SHARED_TMP_TARGET: Optional[tempfile.TemporaryDirectory] = None  # type: ignore[type-arg]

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
        cls._SHARED_TMP_TARGET = tempfile.TemporaryDirectory(prefix="vesper_v0015_demo_target_")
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

        # Confirm NO public `vesper demo` subcommand exists in Python or Rust
        p_py = subprocess.run(
            [sys.executable, "-B", str(VESPER_PY), "demo"],
            cwd=str(self.ws),
            env=self._clean_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_py.returncode, 2)
        if self._SHARED_RUST_BIN is not None:
            p_rs = subprocess.run(
                [str(self._SHARED_RUST_BIN), "demo"],
                cwd=str(self.ws),
                env=self._clean_env({"VESPER_PYTHON_BIN": "disabled"}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_rs.returncode, 2)

    def test_01_canonical_30k_line_http_429_single_execution_and_cross_backend_verify(self) -> None:
        py_cli = [sys.executable, "-B", str(VESPER_PY)]
        engines: List[Tuple[str, List[str]]] = [("python", py_cli)]
        if self._SHARED_RUST_BIN is not None:
            engines.append(("rust", [str(self._SHARED_RUST_BIN)]))

        for exec_name, exec_cli in engines:
            state_dir = self._tmp / f"canonical_state_{exec_name}"
            counter_file = self._tmp / f"canonical_counter_{exec_name}.txt"
            env = self._clean_env({"VESPER_RUST_BIN": "disabled"} if exec_name == "python" else {})

            exec_proc = subprocess.run(
                [
                    *exec_cli,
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
            self.assertEqual(exec_proc.returncode, 1, msg=f"{exec_name}: {exec_proc.stderr}")
            self.assertLessEqual(len(exec_proc.stdout.encode("utf-8")), 1400)
            self.assertIn("HTTP 429 Too Many Requests", exec_proc.stdout)
            self.assertEqual(int(counter_file.read_text(encoding="ascii").strip()), 1)

            page_id = _extract_dynamic_page_id(exec_proc.stdout)

            # Query the SAME stored page across every available reader engine and both --state-dir placements
            for reader_name, reader_cli in engines:
                r_env = self._clean_env({"VESPER_RUST_BIN": "disabled"} if reader_name == "python" else {})
                for flag_style, page_argv in (
                    ("root_space", [*reader_cli, "--state-dir", str(state_dir), "page", page_id]),
                    ("root_eq", [*reader_cli, f"--state-dir={state_dir}", "page", page_id]),
                    ("sub_space", [*reader_cli, "page", "--state-dir", str(state_dir), page_id]),
                    ("sub_eq", [*reader_cli, "page", page_id, f"--state-dir={state_dir}"]),
                ):
                    with self.subTest(exec_engine=exec_name, reader_engine=reader_name, placement=flag_style):
                        g_proc = subprocess.run(
                            [*page_argv, "--grep", "Retry-After", "--verify"],
                            cwd=str(self.ws),
                            env=r_env,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(g_proc.returncode, 0, msg=g_proc.stderr)
                        self.assertIn("15001: Retry-After: 60", g_proc.stdout)

                        l_proc = subprocess.run(
                            [*page_argv, "--lines", "15000:15002", "--verify"],
                            cwd=str(self.ws),
                            env=r_env,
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
                            env=r_env,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(v_proc.returncode, 0, msg=v_proc.stderr)
                        self.assertNotIn("[VESPER PAGE TRUNCATED]", v_proc.stdout)
                        self.assertEqual(len(v_proc.stdout.splitlines()), 30000)
                        self.assertIn("Retry-After: 60", v_proc.stdout)

            # Assert zero re-executions occurred across all grep / lines / verify queries!
            self.assertEqual(int(counter_file.read_text(encoding="ascii").strip()), 1)

    def test_02_randomized_30k_anti_hardcode_trials(self) -> None:
        rng = random.SystemRandom()
        py_cli = [sys.executable, "-B", str(VESPER_PY)]
        engines: List[Tuple[str, List[str]]] = [("python", py_cli)]
        if self._SHARED_RUST_BIN is not None:
            engines.append(("rust", [str(self._SHARED_RUST_BIN)]))

        for trial in range(5):
            target_line = rng.randint(500, 29500)
            wait_sec = rng.randint(7, 3600)
            exec_name, exec_cli = engines[trial % len(engines)]
            read_name, read_cli = engines[(trial + 1) % len(engines)]
            st_dir = self._tmp / f"rand_state_{trial}"
            cnt_file = self._tmp / f"rand_counter_{trial}.txt"

            ep = subprocess.run(
                [
                    *exec_cli,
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
                env=self._clean_env({"VESPER_RUST_BIN": "disabled"} if exec_name == "python" else {}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ep.returncode, 1, msg=f"trial={trial} {ep.stderr}")
            pid = _extract_dynamic_page_id(ep.stdout)

            r_env = self._clean_env({"VESPER_RUST_BIN": "disabled"} if read_name == "python" else {})
            gp = subprocess.run(
                [*read_cli, "--state-dir", str(st_dir), "page", pid, "--grep", "Retry-After", "--verify"],
                cwd=str(self.ws),
                env=r_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gp.returncode, 0, msg=gp.stderr)
            self.assertIn(f"{target_line}: Retry-After: {wait_sec}", gp.stdout)

            span = f"{target_line - 1}:{target_line + 1}"
            lp = subprocess.run(
                [*read_cli, "page", pid, "--state-dir", str(st_dir), "--lines", span, "--verify"],
                cwd=str(self.ws),
                env=r_env,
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

    def _build_four_topologies(self) -> Dict[str, Tuple[Path, Dict[str, str]]]:
        act_mod = load_vesper_module("vesper_act_router_test", "03_guards/activation_manager.py")
        bins_root = self._tmp / "topologies"
        t1_dir = bins_root / "t1_py_only"
        t2_dir = bins_root / "t2_rust_only"
        t3a_py_dir = bins_root / "t3a_py_first"
        t3a_rs_dir = bins_root / "t3a_rs_second"
        t3b_router_dir = bins_root / "t3b_router_first"
        t4_rs_dir = bins_root / "t4_rs_first"
        t4_py_dir = bins_root / "t4_py_second"
        for d in (t1_dir, t2_dir, t3a_py_dir, t3a_rs_dir, t3b_router_dir, t4_rs_dir, t4_py_dir):
            d.mkdir(parents=True, exist_ok=True)

        py_launcher = (
            f"#!{sys.executable}\n"
            "import sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'python')!r})\n"
            "import vesper\n"
            "sys.exit(vesper.main())\n"
        )
        for p_target in (t1_dir / "vesper", t3a_py_dir / "vesper", t4_py_dir / "vesper"):
            p_target.write_text(py_launcher, encoding="ascii")
            p_target.chmod(0o755)
        os.symlink(sys.executable, t4_py_dir / "python3")

        topos: Dict[str, Tuple[Path, Dict[str, str]]] = {
            "T1_python_only": (
                t1_dir / "vesper",
                self._clean_env({"PATH": f"{t1_dir}:{SYS_PATH_CLEAN}", "VESPER_RUST_BIN": "disabled"}),
            ),
        }

        if self._SHARED_RUST_BIN is not None:
            shutil.copy2(self._SHARED_RUST_BIN, t2_dir / "vesper")
            shutil.copy2(self._SHARED_RUST_BIN, t3a_rs_dir / "vesper-rust")
            shutil.copy2(self._SHARED_RUST_BIN, t4_rs_dir / "vesper")

            router_script = act_mod.render_hybrid_cli_router(t3a_rs_dir / "vesper-rust", t3a_py_dir / "vesper")
            router_p = t3b_router_dir / "vesper"
            router_p.write_text(router_script, encoding="ascii")
            router_p.chmod(0o755)

            topos["T2_rust_only"] = (
                t2_dir / "vesper",
                self._clean_env({"PATH": f"{t2_dir}:{SYS_PATH_CLEAN}", "VESPER_PYTHON_BIN": "disabled"}),
            )
            topos["T3a_dual_py_first"] = (
                t3a_py_dir / "vesper",
                self._clean_env(
                    {
                        "PATH": f"{t3a_py_dir}:{t3a_rs_dir}:{SYS_PATH_CLEAN}",
                        "VESPER_RUST_BIN": str(t3a_rs_dir / "vesper-rust"),
                    }
                ),
            )
            topos["T3b_dual_hybrid_router"] = (
                router_p,
                self._clean_env({"PATH": f"{t3b_router_dir}:{t3a_rs_dir}:{SYS_PATH_CLEAN}"}),
            )
            topos["T4_dual_rust_first"] = (
                t4_rs_dir / "vesper",
                self._clean_env({"PATH": f"{t4_rs_dir}:{t4_py_dir}:{SYS_PATH_CLEAN}"}),
            )
        return topos

    def test_03_four_topologies_three_flag_placements_and_six_commands(self) -> None:
        topos = self._build_four_topologies()
        emit_script = self._tmp / "emit_120.py"
        emit_script.write_text(
            "for i in range(1, 121):\n    print('TOPO_SIGNAL_88' if i == 64 else f'row_{i:03d}_data')\n",
            encoding="ascii",
        )

        expected_topo_tag = {
            "T1_python_only": "python-only",
            "T2_rust_only": "rust-only",
            "T3a_dual_py_first": "dual",
            "T3b_dual_hybrid_router": "dual",
            "T4_dual_rust_first": "dual",
        }

        for topo_name, (_exe, env) in topos.items():
            for placement in ("F1_default", "F2_root", "F3_subcmd"):
                case_ws = self._tmp / "matrix" / f"{topo_name}_{placement}"
                case_ws.mkdir(parents=True, exist_ok=True)
                st_dir = case_ws / "custom_state"

                def _wrap(verb: str, tail: Sequence[str]) -> List[str]:
                    if placement == "F1_default":
                        return ["vesper", verb, *tail]
                    if placement == "F2_root":
                        return ["vesper", "--state-dir", str(st_dir), verb, *tail]
                    return ["vesper", verb, f"--state-dir={st_dir}", *tail]

                with self.subTest(topology=topo_name, placement=placement):
                    # 1 & 2: exec + page --verify --grep --lines
                    ep = subprocess.run(
                        _wrap("exec", ["--", sys.executable, "-B", str(emit_script)]),
                        cwd=str(case_ws),
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(ep.returncode, 0, msg=f"{topo_name}/{placement}: {ep.stderr}")
                    pid = _extract_dynamic_page_id(ep.stdout)

                    pp = subprocess.run(
                        _wrap("page", [pid, "--grep", "TOPO_SIGNAL_88", "--verify"]),
                        cwd=str(case_ws),
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(pp.returncode, 0, msg=f"{topo_name}/{placement}: {pp.stderr}")
                    self.assertIn("64: TOPO_SIGNAL_88", pp.stdout)

                    # 3: doctor --json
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
                    self.assertEqual(ddoc["engine"]["topology"], expected_topo_tag[topo_name])
                    self.assertIn("version_detail", ddoc)
                    self.assertGreaterEqual(ddoc["policy"]["active_locks_count"], 38)
                    for host_key in ("claude_code", "cursor", "codex", "antigravity"):
                        self.assertIn(host_key, ddoc["takeover_scope"])
                    # Cursor/Codex/Antigravity inbound folding is unproven in clean sandbox -> must report "unknown"
                    for unproven_host in ("cursor", "codex", "antigravity"):
                        self.assertEqual(ddoc["takeover_scope"][unproven_host]["inbound_folding"], "unknown")

                    # 4: card --json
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

                    # 5: up --json (run on F1 & F2/F3 once per topology to keep runtime fast)
                    if placement in ("F1_default", "F2_root"):
                        up_extra = ["--sessions-dir", str(case_ws)] if topo_name in ("T2_rust_only", "T3b_dual_hybrid_router", "T4_dual_rust_first") else []
                        up_p = subprocess.run(
                            _wrap("up", [*up_extra, "--json"]),
                            cwd=str(case_ws),
                            env=env,
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(up_p.returncode, 0, msg=up_p.stderr)
                        self.assertTrue(json.loads(up_p.stdout)["ok"])

                    # 6: rules --json
                    rp = subprocess.run(
                        _wrap("rules", ["--workspace-only", "--json"]),
                        cwd=str(case_ws),
                        env=env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if topo_name == "T2_rust_only":
                        self.assertEqual(rp.returncode, 2)
                        rdoc = json.loads(rp.stdout)
                        self.assertFalse(rdoc["ok"])
                        self.assertIn("Python control plane", rdoc["error"])
                    else:
                        self.assertEqual(rp.returncode, 0, msg=rp.stderr)
                        rdoc = json.loads(rp.stdout)
                        self.assertTrue(rdoc["ok"])
                        self.assertEqual(rdoc["factory_capability"]["total_factory_locks"], 38)

    def test_04_historical_v0014_db_tamper_corrupt_broken_rust_fallback_and_passthrough(self) -> None:
        py_cli = [sys.executable, "-B", str(VESPER_PY)]
        clis: List[Tuple[str, List[str]]] = [("python", py_cli)]
        if self._SHARED_RUST_BIN is not None:
            clis.append(("rust", [str(self._SHARED_RUST_BIN)]))

        # 1. Seed authentic historical v0.0.14 Python `pages/pg-*` state_dir (no blobs/sha256/)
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

        # 2. Seed authentic historical v0.0.14 Rust CAS + state.sqlite state_dir (no pages/)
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

        for cname, cli in clis:
            env = self._clean_env({"VESPER_RUST_BIN": "disabled"} if cname == "python" else {})
            p1 = subprocess.run(
                [*cli, "--state-dir", str(hist_py), "page", hist_pg_id, "--grep", "Retry-After", "--verify"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, msg=f"{cname}: {p1.stderr}")
            self.assertIn("40: Retry-After: 120", p1.stdout)

            p2 = subprocess.run(
                [*cli, "--state-dir", str(hist_rs), "page", hist_rs_id, "--grep", "Retry-After", "--verify"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, msg=f"{cname}: {p2.stderr}")
            self.assertIn("33: Retry-After: 90", p2.stdout)

        # 3. Anti-false-green tamper check: corrupt 1 byte in CAS blob -> --verify MUST fail closed (exit 1)
        rs_blob.write_bytes(hist_rs_raw + b"!")
        for cname, cli in clis:
            env = self._clean_env({"VESPER_RUST_BIN": "disabled"} if cname == "python" else {})
            bad_p = subprocess.run(
                [*cli, "--state-dir", str(hist_rs), "page", hist_rs_id, "--verify"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_p.returncode, 0, msg=f"{cname} failed to detect tampered CAS blob")
            self.assertIn("SHA-256", bad_p.stderr + bad_p.stdout)

        # 4. Broken VESPER_RUST_BIN upgrade fallback + strict mode + version skew introspection
        corrupt_rust = self._tmp / "broken_vesper_rust"
        corrupt_rust.write_text("#!/bin/sh\necho 'corrupt binary' >&2\nexit 126\n", encoding="ascii")
        corrupt_rust.chmod(0o755)
        fb_env = self._clean_env({"VESPER_RUST_BIN": str(corrupt_rust)})

        # Python page & card fall back seamlessly on hist_py, while doctor flags degraded_fallback=True
        fb_page = subprocess.run(
            [*py_cli, "--state-dir", str(hist_py), "page", hist_pg_id, "--lines", "39:41", "--verify"],
            cwd=str(self.ws),
            env=fb_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(fb_page.returncode, 0, msg=fb_page.stderr)
        self.assertIn("Retry-After: 120", fb_page.stdout)

        fb_doc = subprocess.run(
            [*py_cli, "--state-dir", str(hist_py), "doctor", "--json"],
            cwd=str(self.ws),
            env=fb_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(fb_doc.returncode, 0, msg=fb_doc.stderr)
        fb_json = json.loads(fb_doc.stdout)
        self.assertTrue(fb_json["engine"]["degraded_fallback"])
        self.assertEqual(fb_json["engine"]["rust_engine"]["status"], "degraded")

        # Strict Rust requested -> fails closed explicitly!
        strict_page = subprocess.run(
            [*py_cli, "--state-dir", str(hist_py), "page", hist_pg_id, "--verify"],
            cwd=str(self.ws),
            env={**fb_env, "VESPER_STRICT_RUST": "1"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(strict_page.returncode, 0)
        self.assertIn("VESPER_STRICT_RUST=1", strict_page.stderr + strict_page.stdout)

        # Simulated version skew -> doctor flags version_skew=True
        skew_rust = self._tmp / "skew_vesper_rust"
        skew_rust.write_text("#!/bin/sh\necho 'vesper 0.0.1'\n", encoding="ascii")
        skew_rust.chmod(0o755)
        sk_doc = subprocess.run(
            [*py_cli, "doctor", "--json"],
            cwd=str(self.ws),
            env=self._clean_env({"VESPER_RUST_BIN": str(skew_rust)}),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(sk_doc.returncode, 0)
        sk_json = json.loads(sk_doc.stdout)
        self.assertTrue(sk_json["version_detail"]["version_skew"])
        self.assertTrue(sk_json["engine"]["version_skew"])

        # 5. Codex directory present without verifiable hook manifest -> doctor reports outbound_guard="unknown"
        (self.home / ".codex").mkdir(exist_ok=True)
        cx_doc = subprocess.run(
            [*py_cli, "doctor", "--json"],
            cwd=str(self.ws),
            env=self._clean_env({"VESPER_RUST_BIN": "disabled"}),
            capture_output=True,
            text=True,
            check=False,
        )
        cx_json = json.loads(cx_doc.stdout)
        self.assertEqual(cx_json["takeover_scope"]["codex"]["outbound_guard"], "unknown")
        self.assertEqual(cx_json["takeover_scope"]["codex"]["inbound_folding"], "unknown")

        # 6. TTY, pure-JSON machine flag, and binary NUL passthrough boundaries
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
        for cname, cli in clis:
            pt_st = self._tmp / f"passthrough_{cname}"
            env = self._clean_env({"VESPER_RUST_BIN": "disabled"} if cname == "python" else {})

            # Pure JSON machine-flag passthrough under shim wrap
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

            # Binary NUL passthrough even with --force-fold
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

            if cname == "rust":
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

    def test_05_adversarial_interrogate_hardening_locks(self) -> None:
        py_cli = [sys.executable, "-B", str(VESPER_PY)]
        clis: List[Tuple[str, List[str]]] = [("python", py_cli)]
        if self._SHARED_RUST_BIN is not None:
            clis.append(("rust", [str(self._SHARED_RUST_BIN)]))

        # Seed a real parent-sibling state dir (`../sibling_state` relative to `self.ws`)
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

        for cname, cli in clis:
            env = self._clean_env({"VESPER_RUST_BIN": "disabled"} if cname == "python" else {})
            # 1a. Legitimate non-symlink relative `../sibling_state` succeeds in BOTH Rust and Python
            ok_rel = subprocess.run(
                [*cli, "--state-dir", "../sibling_state", "page", hex_id, "--lines", "1:3", "--verify"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_rel.returncode, 0, msg=f"{cname} relative ../ failed: {ok_rel.stderr}")
            self.assertIn("sib_line_001", ok_rel.stdout)

            # 1b. Symlink traversal tricks (`sym_parent/sibling_state` and `sym_to_sib/pages/..`) MUST fail closed
            for trick_path in (sym_parent / "sibling_state", sym_state / "pages" / ".."):
                bad_sym = subprocess.run(
                    [*cli, "--state-dir", str(trick_path), "page", hex_id, "--verify"],
                    cwd=str(self.ws),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(bad_sym.returncode, 0, msg=f"{cname} allowed symlink traversal {trick_path}")

            # 2. 0-byte truncated state.sqlite MUST fail closed on `page <64-hex> --verify`
            zero_sql_st = self._tmp / f"zero_sqlite_{cname}"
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
            self.assertNotEqual(bad_zero.returncode, 0, msg=f"{cname} failed to reject 0-byte state.sqlite")

            # 3. Root `--json` before `exec -- <cmd> --json` preserves structured JSON metadata envelope
            rj_st = self._tmp / f"root_json_{cname}"
            rj = subprocess.run(
                [*cli, "--json", "--state-dir", str(rj_st), "exec", "--", sys.executable, "-B", "-c", "print('ok')", "--json"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rj.returncode, 0, msg=f"{cname}: {rj.stderr}")
            rj_doc = json.loads(rj.stdout)
            self.assertEqual(rj_doc["exit_code"], 0)
            self.assertFalse(rj_doc["folded"])

        # 4. Doctor false-positive guards: permissions-only settings.local.json + empty plugin dir + multi-path scrub
        (self.ws / ".claude").mkdir(exist_ok=True)
        (self.ws / ".claude" / "settings.local.json").write_text(
            json.dumps({"permissions": {"allow": ["Read(python/03_guards/redline_guard.py)"]}}),
            encoding="ascii",
        )
        (self.home / ".gemini" / "config" / "plugins" / "vesper-redline-guard").mkdir(parents=True, exist_ok=True)
        fake_multi_vol = "rel:/" + "Volumes" + "/SECRET_BOX/st"
        nonexist_probe = self._tmp / "readonly_doc_probe" / "missing_leaf"
        for cname, cli in clis:
            env = self._clean_env({"VESPER_RUST_BIN": "disabled", "VESPER_PYTHON_BIN": "disabled"})
            dp = subprocess.run(
                [*cli, "--state-dir", fake_multi_vol, "doctor", "--json"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dp.returncode, 0, msg=f"{cname}: {dp.stderr}")
            ddoc = json.loads(dp.stdout)
            self.assertEqual(ddoc["takeover_scope"]["claude_code"]["outbound_guard"], "not_installed")
            self.assertEqual(ddoc["takeover_scope"]["antigravity"]["outbound_guard"], "not_installed")
            self.assertNotIn("SECRET_BOX", ddoc["policy"]["resolved_state_dir"])

            # 5. Doctor strict zero-write probe on non-existent --state-dir
            ro_proc = subprocess.run(
                [*cli, "--state-dir", str(nonexist_probe), "doctor", "--json"],
                cwd=str(self.ws),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ro_proc.returncode, 0, msg=f"{cname}: {ro_proc.stderr}")
            self.assertFalse(nonexist_probe.exists(), msg=f"{cname} doctor created {nonexist_probe}")
            self.assertFalse(nonexist_probe.parent.exists(), msg=f"{cname} doctor created {nonexist_probe.parent}")

            # 6. Empty --state-dir ("" / =) and '--state-dir --' MUST fail closed with exit 2 (never creating ./--)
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
                self.assertEqual(bad_sd.returncode, 2, msg=f"{cname} {bad_argv}: rc={bad_sd.returncode}")
                self.assertFalse((self.ws / "--").exists(), msg=f"{cname} created literal './--' dir")

        # 7. T4 PATH discovery MUST check only line-1 shebang (ignoring 'Python' in #!/bin/sh comments)
        if self._SHARED_RUST_BIN is not None:
            d_rs = self._tmp / "shebang_t4_rs"
            d_sh = self._tmp / "shebang_t4_sh"
            d_py = self._tmp / "shebang_t4_py"
            for d in (d_rs, d_sh, d_py):
                d.mkdir(parents=True, exist_ok=True)
            rs_t4 = d_rs / "vesper"
            shutil.copy2(self._SHARED_RUST_BIN, rs_t4)
            sh_wrap = d_sh / "vesper"
            sh_wrap.write_text(
                f"#!/bin/sh\n# Hybrid Rust and Python CLI wrapper\nexec {str(rs_t4)!r} \"$@\"\n",
                encoding="ascii",
            )
            sh_wrap.chmod(0o755)
            py_t4 = d_py / "vesper"
            py_t4.write_text(
                f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(REPO_ROOT / 'python')!r})\nimport vesper\nsys.exit(vesper.main())\n",
                encoding="ascii",
            )
            py_t4.chmod(0o755)
            os.symlink(sys.executable, d_py / "python3")
            t4_sh_proc = subprocess.run(
                [str(rs_t4), "rules", "--workspace-only", "--json"],
                cwd=str(self.ws),
                env=self._clean_env({"PATH": f"{d_rs}:{d_sh}:{d_py}:{SYS_PATH_CLEAN}"}),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(t4_sh_proc.returncode, 0, msg=t4_sh_proc.stdout + t4_sh_proc.stderr)
            self.assertTrue(json.loads(t4_sh_proc.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
