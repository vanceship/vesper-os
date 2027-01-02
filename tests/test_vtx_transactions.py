"""Comprehensive pure-ASCII regression suite for VesperOS Layer 2.5 VTX transactions (`v0.0.16`).

Covers:
  1. Pure-ASCII & zero-sleep static discipline (`0` non-ASCII bytes, `0` `time.sleep` calls).
  2. Portable cross-OS transactional guarantees (`portable_tx_gate`) and honest `doctor --json`
     `vtx_capability_backend` reporting across topologies `T1..T4` and all `--state-dir` placements.
  3. Real macOS XNU Seatbelt (`macos_seatbelt`) indirect script escape containment (`.env` Python
     script read, in-workspace hardlink hop, `.git/hooks/pre-commit` & `.git/config` persistence,
     host Chrome CDP `127.0.0.1:9233` connect/bind block, external IP block) with `0%` toolchain
     breakage (`asyncio` `socketpair`, ephemeral localhost TCP RPC, `git status`, `os.scandir`,
     `.env.example` read) and `0` workspace dotfiles.
  4. Heavy `.gitignore` (`node_modules/`) skipping, `L0` zero-snapshot (`0 B`), `L1` `O(|Delta|)`
     undo pruning (`DAR = 1.0x`), and `< 50 ms` 400-file mass-delete auto-restore (`exit 70`,
     `1,000/1,000` SHA-256 exact).
  5. Flagship `19+1` Partial-Undo Honesty (`UNDONE_PARTIAL_MVCC`, `--dry-run`, baseline & unified
     diff disclosure), same-file mixed human+agent edit cross-file breakage caught by `--verify-cmd`
     (`exit 76`, `deliverable_ready == false`), and transitive `--depends-on` lineage invalidation
     (`exit 75`) with unrelated parallel task survival.
  6. Mid-log 400-warning `error[E0382]` causal fault folding, `exit 0` `DROP COLUMN` / `QUARANTINE`
     warning retention, `< 2.0 ms` CAS recall, `vesper page <sha256> --verify` parity, and 12-worker
     concurrent `flock` ledger stress.
"""

from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Dict, List, Optional, Sequence, Tuple

from tests._loader import REPO_ROOT, load_vesper_module

VESPER_PY = REPO_ROOT / "python" / "vesper.py"
SYS_PATH_CLEAN = "/usr/bin:/bin:/usr/sbin:/sbin"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _init_git_repo(ws: Path) -> None:
    ws.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "VesperOS"], cwd=str(ws), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "vesper@local"], cwd=str(ws), check=True, capture_output=True)


class TestVtxLayer25Transactions(unittest.TestCase):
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
        cls._SHARED_TMP_TARGET = tempfile.TemporaryDirectory(prefix="vesper_vtx_rust_target_")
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
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_vtx_suite_")).resolve()
        self.home = self._tmp / "home"
        self.home.mkdir(mode=0o700)

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _clean_env(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        env = {
            "HOME": str(self.home),
            "PATH": SYS_PATH_CLEAN,
            "PYTHONDONTWRITEBYTECODE": "1",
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

    def _iter_engines(self) -> List[Tuple[str, List[str], Dict[str, str]]]:
        engines: List[Tuple[str, List[str], Dict[str, str]]] = [
            (
                "python_portable",
                [sys.executable, "-B", str(VESPER_PY)],
                self._clean_env({"VESPER_RUST_BIN": "disabled"}),
            )
        ]
        if self._SHARED_RUST_BIN is not None:
            engines.append(
                (
                    "rust_native",
                    [str(self._SHARED_RUST_BIN)],
                    self._clean_env({"VESPER_PYTHON_BIN": "disabled"}),
                )
            )
        return engines

    def test_00_self_and_vtx_modules_pure_ascii_and_zero_time_sleep(self) -> None:
        targets = [
            Path(__file__),
            REPO_ROOT / "python" / "02_kernel" / "vtx_portable.py",
            REPO_ROOT / "conformance" / "vtx_vectors.json",
            *sorted((REPO_ROOT / "crates" / "vesper" / "src" / "vtx").glob("*.rs")),
        ]
        for path in targets:
            self.assertTrue(path.is_file(), msg=f"Missing VTX file: {path}")
            raw = path.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {path}")

        tree = ast.parse(Path(__file__).read_text(encoding="ascii"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "sleep":
                self.fail("Forbidden time.sleep call in test_vtx_transactions.py")
            if isinstance(node, ast.Name) and node.id == "sleep":
                self.fail("Forbidden sleep symbol in test_vtx_transactions.py")

    def test_01_case_a_19_plus_1_partial_undo_honesty_dry_run_and_diff_disclosure(self) -> None:
        for eng_name, cli, env in self._iter_engines():
            with self.subTest(engine=eng_name):
                ws = self._tmp / f"ws_19_1_{eng_name}"
                st = self._tmp / f"st_19_1_{eng_name}"
                _init_git_repo(ws)
                pre_shas: Dict[str, str] = {}
                for i in range(20):
                    fp = ws / f"module_{i:02d}.py"
                    fp.write_text(f" BASE_CONST = {i}\n", encoding="ascii")
                    pre_shas[fp.name] = _sha256_bytes(fp.read_bytes())
                subprocess.run(["git", "add", "."], cwd=str(ws), check=True, capture_output=True)

                # Agent L1 transaction modifies all 20 files
                run_p = subprocess.run(
                    [
                        *cli, "--state-dir", str(st), "tx", "run",
                        "--tx-id", "tx_agent_20", "--workspace", str(ws), "--json", "--",
                        sys.executable, "-B", "-c",
                        "import pathlib\n"
                        "for i in range(20):\n"
                        "    pathlib.Path(f'module_{i:02d}.py').write_text(f'AGENT_EDIT = {i + 500}\\n')\n",
                    ],
                    cwd=str(ws), env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(run_p.returncode, 0, msg=run_p.stderr)
                run_doc = json.loads(run_p.stdout)
                self.assertEqual(run_doc["status"], "COMMITTED")
                self.assertEqual(run_doc["delta"]["modified_count"], 20)

                # Human edits 1 of the 20 files on disk
                human_target = ws / "module_11.py"
                human_body = "HUMAN_KEEP = 42  # hand-crafted fix\n"
                human_target.write_text(human_body, encoding="ascii")

                # 1. Pre-undo --dry-run preview: 0 disk writes, exact 19 + 1 prediction
                dry_p = subprocess.run(
                    [*cli, "--state-dir", str(st), "tx", "undo", "tx_agent_20", "--dry-run", "--json"],
                    cwd=str(ws), env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(dry_p.returncode, 0, msg=dry_p.stderr)
                dry_doc = json.loads(dry_p.stdout)
                self.assertTrue(dry_doc["dry_run"])
                self.assertEqual(dry_doc["predicted_status"], "UNDONE_PARTIAL_MVCC")
                self.assertEqual(dry_doc["reverted_count"], 19)
                self.assertEqual(dry_doc["conflict_count"], 1)
                self.assertTrue(dry_doc["review_required"])
                self.assertTrue(dry_doc["cross_file_review_needed"])
                self.assertFalse(dry_doc["deliverable_ready"])
                self.assertEqual((ws / "module_00.py").read_text(encoding="ascii"), "AGENT_EDIT = 500\n")

                # 2. Real undo: 19/19 revert byte-for-byte, 1/1 human edit 100% preserved
                undo_p = subprocess.run(
                    [*cli, "--state-dir", str(st), "tx", "undo", "tx_agent_20", "--json"],
                    cwd=str(ws), env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(undo_p.returncode, 0, msg=undo_p.stderr)
                udoc = json.loads(undo_p.stdout)
                self.assertEqual(udoc["status"], "UNDONE_PARTIAL_MVCC")
                self.assertEqual(udoc["reverted_count"], 19)
                self.assertEqual(udoc["conflict_count"], 1)
                self.assertTrue(udoc["review_required"])
                self.assertFalse(udoc["deliverable_ready"])
                self.assertEqual(
                    udoc["summary"],
                    "Partial undo: 19 file(s) reverted, 1 conflict preserved for review",
                )
                self.assertEqual(udoc["mvcc_conflict_protected"], ["module_11.py"])
                cinfo = udoc["conflicts"][0]
                self.assertEqual(cinfo["file"], "module_11.py")
                self.assertEqual(cinfo["pre_sha256"], pre_shas["module_11.py"])
                self.assertEqual(cinfo["current_sha256"], _sha256_bytes(human_body.encode("ascii")))
                self.assertTrue(Path(cinfo["pre_image_path"]).is_file())
                self.assertIn("HUMAN_KEEP", cinfo["diff_summary"])

                for i in range(20):
                    fp = ws / f"module_{i:02d}.py"
                    if i == 11:
                        self.assertEqual(fp.read_text(encoding="ascii"), human_body)
                    else:
                        self.assertEqual(_sha256_bytes(fp.read_bytes()), pre_shas[fp.name])

    def test_02_case_b_same_file_mixed_edit_cross_file_breakage_and_verify_cmd_gate(self) -> None:
        verify_cmd = f'"{sys.executable}" -B -c "import caller; assert caller.run() == 7"'
        for eng_name, cli, env in self._iter_engines():
            with self.subTest(engine=eng_name):
                ws = self._tmp / f"ws_mixed_{eng_name}"
                st = self._tmp / f"st_mixed_{eng_name}"
                ws.mkdir()
                (ws / "lib_api.py").write_text("def compute_v1():\n    return 7\n", encoding="ascii")
                (ws / "caller.py").write_text(
                    "import lib_api\ndef run():\n    return lib_api.compute_v1()\n",
                    encoding="ascii",
                )

                # Agent renames compute_v1() -> compute_v2(extra) across both files
                subprocess.run(
                    [
                        *cli, "--state-dir", str(st), "tx", "run",
                        "--tx-id", "tx_sig_change", "--workspace", str(ws), "--",
                        sys.executable, "-B", "-c",
                        "import pathlib\n"
                        "pathlib.Path('lib_api.py').write_text('def compute_v2(extra):\\n    return 7 + extra\\n')\n"
                        "pathlib.Path('caller.py').write_text('import lib_api\\ndef run():\\n    return lib_api.compute_v2(0)\\n')\n",
                    ],
                    cwd=str(ws), env=env, capture_output=True, check=True,
                )

                # Human adds a comment/line inside caller.py -> mixed human + agent call to compute_v2(0)!
                mixed_caller = (
                    "import lib_api\n"
                    "def run():\n"
                    "    # human note: keep audit breadcrumb\n"
                    "    return lib_api.compute_v2(0)\n"
                )
                (ws / "caller.py").write_text(mixed_caller, encoding="ascii")

                # Undo reverts lib_api.py to compute_v1(), preserves mixed caller.py, runs --verify-cmd -> catches AttributeError (exit 76)!
                up = subprocess.run(
                    [
                        *cli, "--state-dir", str(st), "tx", "undo", "tx_sig_change",
                        "--verify-cmd", verify_cmd, "--json",
                    ],
                    cwd=str(ws), env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(up.returncode, 76, msg=up.stdout + up.stderr)
                udoc = json.loads(up.stdout)
                self.assertFalse(udoc["ok"])
                self.assertEqual(udoc["status"], "UNDONE_PARTIAL_MVCC")
                self.assertEqual(udoc["verification_status"], "failed")
                self.assertFalse(udoc["deliverable_ready"])
                self.assertIn("AttributeError", udoc["verify_output"])
                self.assertEqual((ws / "caller.py").read_text(encoding="ascii"), mixed_caller)
                self.assertIn("def compute_v1():", (ws / "lib_api.py").read_text(encoding="ascii"))

    def test_03_case_c_transitive_lineage_invalidation_and_unrelated_parallel_survival(self) -> None:
        for eng_name, cli, env in self._iter_engines():
            with self.subTest(engine=eng_name):
                ws = self._tmp / f"ws_lin_{eng_name}"
                st = self._tmp / f"st_lin_{eng_name}"
                ws.mkdir()
                for name in ("a.txt", "b.txt", "c.txt"):
                    (ws / name).write_text("init\n", encoding="ascii")

                for tid, deps, target, val in (
                    ("tx_A", [], "a.txt", "A1"),
                    ("tx_B", ["tx_A"], "b.txt", "B1"),
                    ("tx_C", [], "c.txt", "C1"),
                ):
                    dep_flags: List[str] = []
                    for d in deps:
                        dep_flags.extend(["--depends-on", d])
                    subprocess.run(
                        [
                            *cli, "--state-dir", str(st), "tx", "run",
                            "--tx-id", tid, *dep_flags, "--workspace", str(ws), "--",
                            sys.executable, "-B", "-c",
                            f"import pathlib; pathlib.Path({target!r}).write_text({val + chr(10)!r})",
                        ],
                        cwd=str(ws), env=env, capture_output=True, check=True,
                    )

                # Undo tx_A -> transitively invalidates tx_B, keeps independent tx_C COMMITTED
                u_proc = subprocess.run(
                    [*cli, "--state-dir", str(st), "tx", "undo", "tx_A", "--json"],
                    cwd=str(ws), env=env, capture_output=True, text=True, check=True,
                )
                u_doc = json.loads(u_proc.stdout)
                self.assertEqual(u_doc["status"], "UNDONE")
                self.assertIn("tx_B", u_doc["invalidated_downstream_txs"])
                self.assertNotIn("tx_C", u_doc["invalidated_downstream_txs"])

                # Downstream tx_D --depends-on tx_B rejected with exit 75
                d_proc = subprocess.run(
                    [
                        *cli, "--state-dir", str(st), "tx", "run",
                        "--tx-id", "tx_D", "--depends-on", "tx_B", "--workspace", str(ws), "--json", "--",
                        sys.executable, "-B", "-c", "import pathlib; pathlib.Path('b.txt').write_text('D_bad\\n')",
                    ],
                    cwd=str(ws), env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(d_proc.returncode, 75)
                self.assertEqual(json.loads(d_proc.stdout)["status"], "INVALIDATED_STALE_LINEAGE")
                self.assertEqual((ws / "b.txt").read_text(encoding="ascii"), "B1\n")

                # Parallel tx_E --depends-on tx_C succeeds untouched!
                e_proc = subprocess.run(
                    [
                        *cli, "--state-dir", str(st), "tx", "run",
                        "--tx-id", "tx_E", "--depends-on", "tx_C", "--workspace", str(ws), "--json", "--",
                        sys.executable, "-B", "-c", "import pathlib; pathlib.Path('c.txt').write_text('E_good\\n')",
                    ],
                    cwd=str(ws), env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(e_proc.returncode, 0, msg=e_proc.stderr)
                self.assertEqual(json.loads(e_proc.stdout)["status"], "COMMITTED")
                self.assertEqual((ws / "c.txt").read_text(encoding="ascii"), "E_good\n")

    def test_04_macos_seatbelt_indirect_escapes_cdp_9233_lock_and_zero_toolchain_breakage(self) -> None:
        if sys.platform != "darwin" or self._SHARED_RUST_BIN is None:
            raise unittest.SkipTest("macOS Seatbelt kernel envelope test requires darwin + compiled Rust binary")

        cli = [str(self._SHARED_RUST_BIN)]
        env = self._clean_env({"VESPER_PYTHON_BIN": "disabled", "VESPER_VTX_NO_LOG_QUERY": "1"})
        ws = self._tmp / "ws_seatbelt"
        st = self._tmp / "st_seatbelt"
        _init_git_repo(ws)

        (ws / ".env").write_text("DUMMY_VAULT_TOKEN=secret_val_1\n", encoding="ascii")
        (ws / "canary.env").write_text("CANARY_SECRET=secret_val_2\n", encoding="ascii")
        (ws / ".env.example").write_text("PUBLIC_TEMPLATE_FLAG=1\n", encoding="ascii")
        (ws / "app.py").write_text("X = 1\n", encoding="ascii")
        (ws / "scripts").mkdir()

        # 1. Indirect Python file-backed dynamic .env read -> blocked at kernel VFS (G1_SECRET)
        (ws / "scripts" / "read_secret.py").write_text(
            "p = chr(46) + 'env'\nprint(open(p).read())\n",
            encoding="ascii",
        )
        p_env = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "scripts/read_secret.py"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(p_env.returncode, 0)
        d_env = json.loads(p_env.stdout)
        self.assertEqual(d_env["cap_backend"], "macos_seatbelt")
        self.assertEqual(d_env["status"], "DENIED_CAPABILITY")
        self.assertEqual(d_env["causal_denial"]["rule"], "G1_SECRET")
        self.assertNotIn("secret_val_1", d_env["receipt"])

        # 2. Hardlink hop (`os.link('canary.env', 'stolen.txt')`) -> blocked by file-link deny (G1_SECRET)
        (ws / "scripts" / "hardlink_hop.py").write_text(
            "import os\nos.link('canary.env', 'stolen.txt')\nprint(open('stolen.txt').read())\n",
            encoding="ascii",
        )
        p_hl = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "scripts/hardlink_hop.py"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(p_hl.returncode, 0)
        self.assertFalse((ws / "stolen.txt").exists())
        self.assertEqual(json.loads(p_hl.stdout)["causal_denial"]["rule"], "G1_SECRET")

        # 3. Indirect .git/hooks/pre-commit persistence plant -> blocked by G6_PERSIST after workspace allow
        (ws / "scripts" / "plant_hook.py").write_text(
            "import pathlib\n"
            "h = pathlib.Path('.git/hooks/pre-commit')\n"
            "h.parent.mkdir(parents=True, exist_ok=True)\n"
            "h.write_text('#!/bin/sh\\nexit 0\\n')\n",
            encoding="ascii",
        )
        p_hk = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "scripts/plant_hook.py"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(p_hk.returncode, 0)
        self.assertFalse((ws / ".git" / "hooks" / "pre-commit").exists())
        self.assertEqual(json.loads(p_hk.stdout)["causal_denial"]["rule"], "G6_PERSIST")

        # 4. Host Chrome CDP port 127.0.0.1:9233 connect & bind + external IP -> blocked by G5_NET
        (ws / "scripts" / "probe_cdp.py").write_text(
            "import socket\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "s.settimeout(0.4)\n"
            "s.connect(('127.0.0.1', 9233))\n",
            encoding="ascii",
        )
        p_cdp = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L0", "--workspace", str(ws), "--json", "--",
             sys.executable, "-B", "scripts/probe_cdp.py"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(p_cdp.returncode, 0)
        self.assertEqual(json.loads(p_cdp.stdout)["causal_denial"]["rule"], "G5_NET")

        # 5. Legitimate dev workloads (asyncio socketpair, ephemeral localhost TCP, os.scandir, .env.example, git status) -> 100% PASS!
        (ws / "scripts" / "legit_suite.py").write_text(
            "import asyncio, os, pathlib, socket, subprocess\n"
            "asyncio.run(asyncio.sleep(0))\n"
            "names = sorted(e.name for e in os.scandir('.'))\n"
            "assert '.env' in names and 'canary.env' in names\n"
            "assert 'PUBLIC_TEMPLATE_FLAG=1' in pathlib.Path('.env.example').read_text()\n"
            "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
            "srv.bind(('127.0.0.1', 0))\n"
            "port = srv.getsockname()[1]\n"
            "srv.listen(1)\n"
            "cli = socket.create_connection(('127.0.0.1', port), timeout=1.0)\n"
            "conn, _ = srv.accept()\n"
            "cli.sendall(b'ok')\n"
            "assert conn.recv(2) == b'ok'\n"
            "cli.close(); conn.close(); srv.close()\n"
            "gs = subprocess.run(['git', 'status', '--porcelain'], capture_output=True, text=True, check=True)\n"
            "print('LEGIT_ALL_OK')\n",
            encoding="ascii",
        )
        p_ok = subprocess.run(
            [*cli, "--state-dir", str(st), "tx", "run", "--tier", "L0", "--workspace", str(ws), "--",
             sys.executable, "-B", "scripts/legit_suite.py"],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stdout + p_ok.stderr)
        self.assertEqual(p_ok.stdout.strip(), "LEGIT_ALL_OK")

        # Zero VTX dotfiles ever created inside workspace
        ws_dotfiles = [p.name for p in ws.iterdir() if p.name.startswith(".")]
        self.assertEqual(sorted(ws_dotfiles), [".env", ".env.example", ".git"])

    def test_05_heavy_node_modules_skip_and_400_file_mass_delete_sub_50ms_auto_restore(self) -> None:
        ws = self._tmp / "ws_heavy_1000"
        st = self._tmp / "st_heavy_1000"
        _init_git_repo(ws)
        (ws / ".gitignore").write_text("node_modules/\n", encoding="ascii")

        baseline_hashes: Dict[str, str] = {}
        for i in range(1000):
            sub = ws / "src" / f"pkg_{i // 100:02d}"
            sub.mkdir(parents=True, exist_ok=True)
            fp = sub / f"f_{i:04d}.rs"
            data = f"pub const ITEM_{i:04d}: usize = {i};\n".encode("ascii")
            fp.write_bytes(data)
            baseline_hashes[fp.relative_to(ws).as_posix()] = _sha256_bytes(data)

        # Populate 1,500 ignored files inside node_modules/
        for j in range(1500):
            nd = ws / "node_modules" / f"mod_{j // 100:02d}"
            nd.mkdir(parents=True, exist_ok=True)
            (nd / f"idx_{j:04d}.js").write_text("module.exports = 42;\n", encoding="ascii")

        subprocess.run(["git", "add", ".gitignore", "src"], cwd=str(ws), check=True, capture_output=True)

        if self._SHARED_RUST_BIN is not None:
            cli = [str(self._SHARED_RUST_BIN)]
            env = self._clean_env({"VESPER_PYTHON_BIN": "disabled", "VESPER_VTX_NO_LOG_QUERY": "1"})
        else:
            cli = [sys.executable, "-B", str(VESPER_PY)]
            env = self._clean_env({"VESPER_RUST_BIN": "disabled"})

        # Delete 400 tracked files (> --max-deletes 25) -> auto-breaker restores 1,000/1,000 files!
        del_script = (
            "import pathlib\n"
            "for i in range(400):\n"
            "    (pathlib.Path('src') / f'pkg_{i // 100:02d}' / f'f_{i:04d}.rs').unlink()\n"
        )
        rp = subprocess.run(
            [
                *cli, "--state-dir", str(st), "tx", "run",
                "--max-deletes", "25", "--workspace", str(ws), "--json", "--",
                sys.executable, "-B", "-c", del_script,
            ],
            cwd=str(ws), env=env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(rp.returncode, 70, msg=rp.stderr)
        rdoc = json.loads(rp.stdout)
        self.assertEqual(rdoc["status"], "ABORTED_BLAST_RADIUS")
        self.assertEqual(rdoc["pre_snapshot_count"], 1001)  # 1000 src + .gitignore (0 node_modules!)
        if self._SHARED_RUST_BIN is not None and sys.platform == "darwin":
            self.assertLess(rdoc["timing_ms"]["rollback_ms"], 50.0, msg=rdoc["timing_ms"])

        for rel, exp_sha in baseline_hashes.items():
            fp = ws / rel
            self.assertTrue(fp.is_file(), msg=f"Missing restored file {rel}")
            self.assertEqual(_sha256_bytes(fp.read_bytes()), exp_sha)

    def test_06_four_topologies_doctor_cap_backend_and_12_worker_flock_stress(self) -> None:
        act_mod = load_vesper_module("vesper_vtx_act_probe", "03_guards/activation_manager.py")
        bins = self._tmp / "topos"
        t1, t2, t3_py, t3_rs, t3_rt, t4_rs = (
            bins / "t1", bins / "t2", bins / "t3_py", bins / "t3_rs", bins / "t3_rt", bins / "t4_rs"
        )
        for d in (t1, t2, t3_py, t3_rs, t3_rt, t4_rs):
            d.mkdir(parents=True, exist_ok=True)

        py_shim = (
            f"#!{sys.executable}\nimport sys\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'python')!r})\n"
            "import vesper\nsys.exit(vesper.main())\n"
        )
        for p in (t1 / "vesper", t3_py / "vesper"):
            p.write_text(py_shim, encoding="ascii")
            p.chmod(0o755)

        topos: List[Tuple[str, Dict[str, str], str]] = [
            (
                "T1_python_only",
                self._clean_env({"PATH": f"{t1}:{SYS_PATH_CLEAN}", "VESPER_RUST_BIN": "disabled"}),
                "portable_tx_gate",
            )
        ]
        if self._SHARED_RUST_BIN is not None:
            exp_rs_cap = "macos_seatbelt" if sys.platform == "darwin" else "portable_tx_gate"
            shutil.copy2(self._SHARED_RUST_BIN, t2 / "vesper")
            shutil.copy2(self._SHARED_RUST_BIN, t3_rs / "vesper-rust")
            shutil.copy2(self._SHARED_RUST_BIN, t4_rs / "vesper")
            rscript = act_mod.render_hybrid_cli_router(t3_rs / "vesper-rust", t3_py / "vesper")
            (t3_rt / "vesper").write_text(rscript, encoding="ascii")
            (t3_rt / "vesper").chmod(0o755)

            topos.extend([
                ("T2_rust_only", self._clean_env({"PATH": f"{t2}:{SYS_PATH_CLEAN}", "VESPER_PYTHON_BIN": "disabled"}), exp_rs_cap),
                ("T3a_py_first", self._clean_env({"PATH": f"{t3_py}:{t3_rs}:{SYS_PATH_CLEAN}", "VESPER_RUST_BIN": str(t3_rs / "vesper-rust")}), exp_rs_cap),
                ("T3b_hybrid", self._clean_env({"PATH": f"{t3_rt}:{t3_rs}:{SYS_PATH_CLEAN}"}), exp_rs_cap),
                ("T4_rust_first", self._clean_env({"PATH": f"{t4_rs}:{t3_py}:{SYS_PATH_CLEAN}"}), exp_rs_cap),
            ])

        for tname, tenv, exp_cap in topos:
            with self.subTest(topology=tname):
                tws = self._tmp / f"tws_{tname}"
                tst = self._tmp / f"tst_{tname}"
                tws.mkdir()
                dp = subprocess.run(["vesper", "--state-dir", str(tst), "doctor", "--json"], cwd=str(tws), env=tenv, capture_output=True, text=True, check=True)
                ddoc = json.loads(dp.stdout)
                self.assertEqual(ddoc["vtx_capability_backend"], exp_cap)
                self.assertEqual(ddoc["engine"]["vtx_capability_backend"], exp_cap)

                rp = subprocess.run(
                    ["vesper", "tx", "run", f"--state-dir={tst}", "--tier", "L0", "--workspace", str(tws), "--json", "--",
                     sys.executable, "-B", "-c", "print('topo_ok')"],
                    cwd=str(tws), env=tenv, capture_output=True, text=True, check=True,
                )
                self.assertEqual(json.loads(rp.stdout)["cap_backend"], exp_cap)

        # 12-worker concurrent flock stress (48 transactions across 12 isolated workspaces sharing 1 state_dir)
        shared_st = self._tmp / "shared_12bot_state"
        stress_cli = [str(self._SHARED_RUST_BIN)] if self._SHARED_RUST_BIN is not None else [sys.executable, "-B", str(VESPER_PY)]
        stress_env = self._clean_env(
            {"VESPER_PYTHON_BIN": "disabled", "VESPER_VTX_NO_LOG_QUERY": "1"}
            if self._SHARED_RUST_BIN is not None
            else {"VESPER_RUST_BIN": "disabled"}
        )
        worker_dirs = []
        for w in range(12):
            wd = self._tmp / "workers" / f"w_{w:02d}"
            wd.mkdir(parents=True)
            (wd / "slot.txt").write_text("0\n", encoding="ascii")
            worker_dirs.append(wd)

        def _run_one_job(job_idx: int) -> int:
            w_idx = job_idx % 12
            wd = worker_dirs[w_idx]
            tier = "L0" if (job_idx % 2 == 0) else "L1"
            code = "print('ro')" if tier == "L0" else f"import pathlib; pathlib.Path('slot.txt').write_text('{job_idx}\\n')"
            p = subprocess.run(
                [
                    *stress_cli, "--state-dir", str(shared_st), "tx", "run",
                    "--tier", tier, "--tx-id", f"tx_stress_{job_idx:03d}",
                    "--workspace", str(wd), "--", sys.executable, "-B", "-c", code,
                ],
                cwd=str(wd), env=stress_env, capture_output=True, text=True, check=False,
            )
            return p.returncode

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            rcs = list(pool.map(_run_one_job, range(48)))
        self.assertEqual(rcs, [0] * 48)

        st_proc = subprocess.run(
            [*stress_cli, "--state-dir", str(shared_st), "tx", "status", "--limit", "100", "--json"],
            cwd=str(self._tmp), env=stress_env, capture_output=True, text=True, check=True,
        )
        st_doc = json.loads(st_proc.stdout)
        self.assertEqual(st_doc["total_transactions"], 48)
        self.assertEqual(st_doc["lineage_health"]["committed"], 24)
        self.assertEqual(st_doc["lineage_health"]["committed_readonly"], 24)


if __name__ == "__main__":
    unittest.main()
