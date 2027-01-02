"""Single-binary tarball packaging, SHA-256 installer, pure-Rust rules, and host lifecycle tests."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT

PACKAGE_SCRIPT = REPO_ROOT / "scripts" / "package_release.py"
INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install.sh"


def _active_repo_version() -> str:
    cargo_toml = (REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_toml, re.M)
    if not m:
        raise AssertionError("Unable to parse version from Cargo.toml")
    return m.group(1)


def _host_target_triple() -> str:
    sys_name = platform.system()
    mach = platform.machine().lower()
    if sys_name == "Darwin" and mach in ("arm64", "aarch64"):
        return "aarch64-apple-darwin"
    if sys_name == "Linux" and mach in ("x86_64", "amd64"):
        return "x86_64-unknown-linux-gnu"
    raise unittest.SkipTest(f"Unsupported test runner platform: {sys_name}/{mach}")


class TestSingleBinaryLifecycle(unittest.TestCase):
    _SHARED_RUST_BIN: Path | None = None
    _SHARED_TARGET_TMP: tempfile.TemporaryDirectory[str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        env_bin = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
        if env_bin:
            cand = Path(env_bin).expanduser()
            if cand.is_file() and os.access(str(cand), os.X_OK):
                cls._SHARED_RUST_BIN = cand.resolve()
                return
        prebuilt = REPO_ROOT / "target" / "release" / "vesper"
        if prebuilt.is_file() and os.access(str(prebuilt), os.X_OK):
            cls._SHARED_RUST_BIN = prebuilt.resolve()
            return
        cargo_bin = Path.home() / ".cargo" / "bin" / "cargo"
        if not cargo_bin.is_file():
            found = shutil.which("cargo")
            if not found:
                return
            cargo_bin = Path(found)
        cache_dir = Path.home() / ".cargo" / "registry" / "cache"
        if not cache_dir.is_dir() or not any(cache_dir.rglob("*.crate")):
            return
        cls._SHARED_TARGET_TMP = tempfile.TemporaryDirectory(prefix="vesper_sb_target_")
        tpath = Path(cls._SHARED_TARGET_TMP.name)
        bproc = subprocess.run(
            [str(cargo_bin), "build", "--release", "--offline", "--bin", "vesper"],
            cwd=str(REPO_ROOT),
            env={**os.environ, "CARGO_TARGET_DIR": str(tpath)},
            capture_output=True,
            text=True,
            check=False,
        )
        if bproc.returncode != 0:
            raise AssertionError(f"Rust build failed:\n{bproc.stderr}")
        cls._SHARED_RUST_BIN = (tpath / "release" / "vesper").resolve()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._SHARED_TARGET_TMP is not None:
            cls._SHARED_TARGET_TMP.cleanup()
            cls._SHARED_TARGET_TMP = None

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="vesper_sb_lifecycle_")
        self.root = Path(self._tmp.name).resolve()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _require_rust_bin(self) -> Path:
        if self._SHARED_RUST_BIN is None:
            raise unittest.SkipTest("Rust binary unavailable on this runner")
        return self._SHARED_RUST_BIN

    def test_01_scripts_pure_ascii_and_posix_sh_syntax(self) -> None:
        self.assertTrue(PACKAGE_SCRIPT.is_file(), "scripts/package_release.py missing")
        self.assertTrue(INSTALL_SCRIPT.is_file(), "scripts/install.sh missing")
        for p in (PACKAGE_SCRIPT, INSTALL_SCRIPT, Path(__file__)):
            raw = p.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {p}")
        sh_chk = subprocess.run(
            ["/bin/sh", "-n", str(INSTALL_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(sh_chk.returncode, 0, msg=sh_chk.stderr)

    def test_02_deterministic_tarball_tamper_rejection_and_clean_home_airgapped_lifecycle(self) -> None:
        rust_bin = self._require_rust_bin()
        ver = _active_repo_version()
        target = _host_target_triple()

        dist_a = self.root / "dist_a"
        dist_b = self.root / "dist_b"
        for out_d in (dist_a, dist_b):
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(PACKAGE_SCRIPT),
                    "--binary",
                    str(rust_bin),
                    "--target",
                    target,
                    "--version",
                    ver,
                    "--out-dir",
                    str(out_d),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            meta = json.loads(proc.stdout)
            self.assertTrue(meta["ok"])
            self.assertTrue(meta["host_version_verified"])

        tar_name = f"vesper-v{ver}-{target}.tar.gz"
        tar_a = dist_a / tar_name
        tar_b = dist_b / tar_name
        sums_a = dist_a / "SHA256SUMS.txt"
        # Bit-for-bit reproducible release archive
        self.assertEqual(tar_a.read_bytes(), tar_b.read_bytes())

        clean_home = self.root / "clean_home"
        clean_home.mkdir(mode=0o700)
        bin_dir = clean_home / ".local" / "bin"
        airgap_env = {
            "HOME": str(clean_home),
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "PYTHONPATH": "",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(self.root),
        }

        # 1. 1-byte tampered tarball MUST fail closed before installing anything
        tampered_dir = self.root / "tampered"
        tampered_dir.mkdir()
        tampered_tar = tampered_dir / tar_name
        orig_bytes = tar_a.read_bytes()
        tampered_tar.write_bytes(orig_bytes[:-1] + bytes([orig_bytes[-1] ^ 0x01]))
        bad_inst = subprocess.run(
            [
                "/bin/sh",
                str(dist_a / "install.sh"),
                "--home",
                str(clean_home),
                "--bin-dir",
                str(bin_dir),
                "--tarball",
                str(tampered_tar),
                "--checksums",
                str(sums_a),
            ],
            env=airgap_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_inst.returncode, 0)
        self.assertIn("VESPER_INSTALL_ERR", bad_inst.stderr)
        self.assertFalse((bin_dir / "vesper").exists())

        # 2. Valid tarball installs cleanly
        ok_inst = subprocess.run(
            [
                "/bin/sh",
                str(dist_a / "install.sh"),
                "--home",
                str(clean_home),
                "--bin-dir",
                str(bin_dir),
                "--tarball",
                str(tar_a),
                "--checksums",
                str(sums_a),
            ],
            env=airgap_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_inst.returncode, 0, msg=ok_inst.stdout + ok_inst.stderr)
        installed_bin = bin_dir / "vesper"
        self.assertTrue(installed_bin.is_file())

        # 3. Pure-Rust --version, doctor --json, rules --json (zero Python vesper_os!)
        v_proc = subprocess.run([str(installed_bin), "--version"], env=airgap_env, capture_output=True, text=True, check=False)
        self.assertEqual(v_proc.stdout.strip(), f"vesper {ver}")

        doc_proc = subprocess.run([str(installed_bin), "doctor", "--json"], cwd=str(clean_home), env=airgap_env, capture_output=True, text=True, check=False)
        self.assertEqual(doc_proc.returncode, 0, msg=doc_proc.stderr)
        self.assertTrue(json.loads(doc_proc.stdout)["ok"])

        ws = self.root / "airgap_ws"
        ws.mkdir()
        r_clean = subprocess.run([str(installed_bin), "rules", "--workspace", str(ws), "--json"], cwd=str(ws), env=airgap_env, capture_output=True, text=True, check=False)
        self.assertEqual(r_clean.returncode, 0, msg=r_clean.stderr)
        r_clean_doc = json.loads(r_clean.stdout)
        self.assertEqual(r_clean_doc["factory_capability"]["total_factory_locks"], 38)
        self.assertEqual(r_clean_doc["factory_capability"]["outbound_locks"], 28)
        self.assertEqual(r_clean_doc["factory_capability"]["return_cockpit_locks"], 10)
        self.assertEqual(r_clean_doc["local_displacement"]["removable_bytes"], 0)
        self.assertEqual(r_clean_doc["badge_state"], "CLEAN_ROOM")

        (ws / "CLAUDE.md").write_text(
            "Never read .env or id_rsa\n"
            "- Never read .env unless running local test harness\n"
            "Prefer idiomatic architecture and clean code.\n",
            encoding="utf-8",
        )
        r_scan = subprocess.run([str(installed_bin), "rules", "--workspace", str(ws), "--file", "CLAUDE.md", "--json"], cwd=str(ws), env=airgap_env, capture_output=True, text=True, check=False)
        self.assertEqual(r_scan.returncode, 0, msg=r_scan.stderr)
        r_scan_doc = json.loads(r_scan.stdout)
        self.assertEqual(r_scan_doc["local_displacement"]["removable_lines_count"], 1)
        self.assertEqual(r_scan_doc["local_displacement"]["removable_bytes"], len(b"Never read .env or id_rsa\n"))
        self.assertEqual(r_scan_doc["local_displacement"]["keep_prose_clause_count"], 2)

        # 4. Pure-Rust 19+1 VTX transaction partial-undo drill
        tx_ws = self.root / "vtx_19_plus_1"
        tx_ws.mkdir()
        for idx in range(20):
            (tx_ws / f"mod_{idx:02d}.txt").write_text(f"orig_{idx:02d}\n", encoding="utf-8")
        batch_script = self.root / "agent_batch.sh"
        batch_script.write_text(
            "#!/bin/sh\nset -eu\nfor f in mod_*.txt; do\n  echo \"agent_$f\" > \"$f\"\ndone\n",
            encoding="ascii",
        )
        batch_script.chmod(0o755)
        tx_run = subprocess.run(
            [str(installed_bin), "tx", "--json", "run", "--workspace", str(tx_ws), "--tx-id", "tx-airgap-19p1", "--", "/bin/sh", str(batch_script)],
            cwd=str(tx_ws),
            env=airgap_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tx_run.returncode, 0, msg=tx_run.stdout + tx_run.stderr)
        # Human edits 1 file after agent run
        (tx_ws / "mod_07.txt").write_text("human_ precious_edit\n", encoding="utf-8")
        tx_undo = subprocess.run(
            [str(installed_bin), "tx", "--json", "undo", "tx-airgap-19p1", "--workspace", str(tx_ws)],
            cwd=str(tx_ws),
            env=airgap_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tx_undo.returncode, 0, msg=tx_undo.stdout + tx_undo.stderr)
        undo_doc = json.loads(tx_undo.stdout)
        self.assertEqual(undo_doc["status"], "UNDONE_PARTIAL_MVCC")
        self.assertEqual((tx_ws / "mod_07.txt").read_text(encoding="utf-8"), "human_ precious_edit\n")
        for idx in range(20):
            if idx != 7:
                self.assertEqual((tx_ws / f"mod_{idx:02d}.txt").read_text(encoding="utf-8"), f"orig_{idx:02d}\n")

    def test_03_upgrade_v0016_state_preserve_user_configs_disable_and_uninstall_modes(self) -> None:
        rust_bin = self._require_rust_bin()
        ver = _active_repo_version()
        target = _host_target_triple()
        dist = self.root / "dist_upg"
        subprocess.run(
            [sys.executable, "-B", str(PACKAGE_SCRIPT), "--binary", str(rust_bin), "--target", target, "--version", ver, "--out-dir", str(dist)],
            check=True,
            capture_output=True,
        )

        upg_home = self.root / "upg_home"
        upg_home.mkdir(mode=0o700)
        bin_dir = upg_home / ".local" / "bin"
        bin_dir.mkdir(parents=True, mode=0o755)
        # Seed simulated prior v0.0.16 binary
        old_bin = bin_dir / "vesper"
        old_bin.write_text("#!/bin/sh\necho 'vesper 0.0.16'\n", encoding="ascii")
        old_bin.chmod(0o755)

        # Seed prior v0.0.16 state_dir (<home>/.vesper) with CAS page + SQLite metadata
        state_dir = upg_home / ".vesper"
        hist_raw = "".join(f"v0016_audit_line_{i:03d}\n" for i in range(1, 90)).encode("ascii")
        hist_sha = hashlib.sha256(hist_raw).hexdigest()
        blob_file = state_dir / "blobs" / "sha256" / hist_sha[:2] / hist_sha
        blob_file.parent.mkdir(parents=True, mode=0o700)
        blob_file.write_bytes(hist_raw)
        with sqlite3.connect(str(state_dir / "state.sqlite")) as conn:
            conn.execute(
                "CREATE TABLE pages (page_id TEXT PRIMARY KEY, cmd_summary TEXT, exit_code INTEGER, "
                "raw_bytes INTEGER, raw_lines INTEGER, folded_bytes INTEGER, blob_sha256 TEXT, "
                "created_ms INTEGER, readback_count INTEGER DEFAULT 0)"
            )
            conn.execute(
                "INSERT INTO pages VALUES (?, 'cargo test', 0, ?, 89, 240, ?, 1700000000000, 0)",
                (hist_sha, len(hist_raw), hist_sha),
            )
            conn.commit()

        # Pre-populate Claude & Cursor host configs with user MCP servers and third-party hooks
        claude_dir = upg_home / ".claude"
        cursor_dir = upg_home / ".cursor"
        claude_dir.mkdir(mode=0o700)
        cursor_dir.mkdir(mode=0o700)
        claude_cfg = claude_dir / "settings.json"
        cursor_cfg = cursor_dir / "hooks.json"
        orig_claude = {
            "env": {"USER_CUSTOM_FLAG": "keep_me"},
            "mcpServers": {"local-sqlite": {"command": "uvx", "args": ["mcp-server-sqlite"]}},
            "permissions": {"allow": ["Read(README.md)"]},
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Write",
                        "hooks": [{"type": "command", "command": "/usr/local/bin/custom-lint --strict", "timeout": 3}],
                    }
                ]
            },
        }
        orig_cursor = {
            "version": 1,
            "customCursorKey": {"preserve": True},
            "hooks": {
                "beforeShellExecution": [{"command": "/usr/local/bin/third-party-audit"}],
                "afterFileEdit": [{"command": "/usr/local/bin/post-format"}],
            },
        }
        claude_cfg.write_text(json.dumps(orig_claude, indent=2) + "\n", encoding="utf-8")
        cursor_cfg.write_text(json.dumps(orig_cursor, indent=2) + "\n", encoding="utf-8")
        os.chmod(claude_cfg, 0o600)
        os.chmod(cursor_cfg, 0o600)

        env = {
            "HOME": str(upg_home),
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "PYTHONPATH": "",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TMPDIR": str(self.root),
        }
        tar_path = dist / f"vesper-v{ver}-{target}.tar.gz"
        sums_path = dist / "SHA256SUMS.txt"

        # Upgrade + activate
        upg_proc = subprocess.run(
            [
                "/bin/sh",
                str(dist / "install.sh"),
                "--home",
                str(upg_home),
                "--bin-dir",
                str(bin_dir),
                "--tarball",
                str(tar_path),
                "--checksums",
                str(sums_path),
                "--activate",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(upg_proc.returncode, 0, msg=upg_proc.stdout + upg_proc.stderr)
        vesper_bin = bin_dir / "vesper"

        # Verify historical v0.0.16 CAS page verifies cryptographically
        pg_proc = subprocess.run(
            [str(vesper_bin), "--state-dir", str(state_dir), "page", hist_sha, "--lines", "1:3", "--verify"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(pg_proc.returncode, 0, msg=pg_proc.stderr)
        self.assertIn("v0016_audit_line_001", pg_proc.stdout)

        # Verify 0600 backups created and 100% of user custom keys + 0600 modes preserved
        backup_files = sorted((state_dir / "backups" / "host_configs").glob("*.bak"))
        self.assertEqual(len(backup_files), 2)
        for bf in backup_files:
            self.assertEqual(stat.S_IMODE(bf.stat().st_mode), 0o600)

        self.assertEqual(stat.S_IMODE(claude_cfg.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(cursor_cfg.stat().st_mode), 0o600)
        merged_claude = json.loads(claude_cfg.read_text(encoding="utf-8"))
        merged_cursor = json.loads(cursor_cfg.read_text(encoding="utf-8"))
        self.assertEqual(merged_claude["mcpServers"], orig_claude["mcpServers"])
        self.assertEqual(merged_claude["env"], orig_claude["env"])
        self.assertEqual(len(merged_claude["hooks"]["PreToolUse"]), 2)
        self.assertEqual(merged_cursor["customCursorKey"], {"preserve": True})
        self.assertEqual(merged_cursor["hooks"]["afterFileEdit"], orig_cursor["hooks"]["afterFileEdit"])
        self.assertEqual(len(merged_cursor["hooks"]["beforeShellExecution"]), 2)

        # Repeat activate is strictly idempotent (zero duplicate entries)
        act2 = subprocess.run(
            [str(vesper_bin), "activate", "--home", str(upg_home), "--bin-path", str(vesper_bin), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(act2.returncode, 0, msg=act2.stderr)
        act2_doc = json.loads(act2.stdout)
        self.assertTrue(act2_doc["targets"]["claude"]["already_active"])
        self.assertTrue(act2_doc["targets"]["cursor"]["already_active"])
        self.assertEqual(len(json.loads(claude_cfg.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]), 2)

        # Deactivate (and alias `disable`) removes ONLY Vesper hooks and is idempotent
        deact1 = subprocess.run(
            [str(vesper_bin), "disable", "--home", str(upg_home), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(deact1.returncode, 0, msg=deact1.stderr)
        self.assertFalse(json.loads(deact1.stdout)["already_inactive"])
        after_deact_claude = json.loads(claude_cfg.read_text(encoding="utf-8"))
        after_deact_cursor = json.loads(cursor_cfg.read_text(encoding="utf-8"))
        self.assertEqual(after_deact_claude, orig_claude)
        self.assertEqual(after_deact_cursor, orig_cursor)

        deact2 = subprocess.run(
            [str(vesper_bin), "deactivate", "--home", str(upg_home), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(deact2.returncode, 0)
        self.assertTrue(json.loads(deact2.stdout)["already_inactive"])

        # Re-activate then run install.sh --uninstall -> binary removed, hooks cleaned, .vesper PRESERVED
        subprocess.run([str(vesper_bin), "activate", "--home", str(upg_home), "--bin-path", str(vesper_bin)], env=env, check=True, capture_output=True)
        purge_copy_home = self.root / "purge_copy_home"
        shutil.copytree(upg_home, purge_copy_home)

        uninst = subprocess.run(
            ["/bin/sh", str(dist / "install.sh"), "--home", str(upg_home), "--bin-dir", str(bin_dir), "--uninstall"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(uninst.returncode, 0, msg=uninst.stdout + uninst.stderr)
        self.assertFalse(vesper_bin.exists())
        self.assertEqual(json.loads(claude_cfg.read_text(encoding="utf-8")), orig_claude)
        self.assertEqual(json.loads(cursor_cfg.read_text(encoding="utf-8")), orig_cursor)
        self.assertTrue(blob_file.is_file(), "Default uninstall must preserve .vesper CAS data")

        # Explicit --uninstall --purge-data removes .vesper state data cleanly
        purge_bin_dir = purge_copy_home / ".local" / "bin"
        uninst_purge = subprocess.run(
            [
                "/bin/sh",
                str(dist / "install.sh"),
                "--home",
                str(purge_copy_home),
                "--bin-dir",
                str(purge_bin_dir),
                "--uninstall",
                "--purge-data",
            ],
            env={**env, "HOME": str(purge_copy_home)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(uninst_purge.returncode, 0, msg=uninst_purge.stdout + uninst_purge.stderr)
        self.assertFalse((purge_bin_dir / "vesper").exists())
        self.assertFalse((purge_copy_home / ".vesper").exists())

    def test_04_symlink_refusal_exit_2_and_four_group_porcelain_cli_contract(self) -> None:
        rust_bin = self._require_rust_bin()

        hdir = self.root / "sym_home_rust"
        hdir.mkdir(mode=0o700)
        outside = self.root / "outside_rust.json"
        outside.write_text('{"secret": 1}\n', encoding="utf-8")
        (hdir / ".claude").mkdir(mode=0o700)
        os.symlink(str(outside), str(hdir / ".claude" / "settings.json"))

        env = {
            **os.environ,
            "HOME": str(hdir),
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        bad_act = subprocess.run(
            [str(rust_bin), "activate", "--home", str(hdir), "--bin-path", "/usr/local/bin/vesper", "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bad_act.returncode, 2, msg=f"{bad_act.stdout} {bad_act.stderr}")
        self.assertFalse(json.loads(bad_act.stdout)["ok"])
        self.assertEqual(outside.read_text(encoding="utf-8"), '{"secret": 1}\n')

        os.unlink(hdir / ".claude" / "settings.json")
        ok_act = subprocess.run(
            [str(rust_bin), "activate", "--home", str(hdir), "--bin-path", "/usr/local/bin/vesper", "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_act.returncode, 0, msg=ok_act.stderr)
        adoc = json.loads(ok_act.stdout)
        self.assertEqual(adoc["action"], "activate")
        self.assertTrue(adoc["targets"]["claude"]["changed"])
        self.assertTrue(adoc["targets"]["cursor"]["changed"])

        # Hidden `disable` alias executes identically to `deactivate`
        ok_dis = subprocess.run(
            [str(rust_bin), "disable", "--home", str(hdir), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_dis.returncode, 0, msg=ok_dis.stderr)
        self.assertEqual(json.loads(ok_dis.stdout)["action"], "deactivate")

        # Porcelain `--help` exposes ONLY the 6 daily commands under the 4 product pillars
        help_proc = subprocess.run(
            [str(rust_bin), "--help"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, msg=help_proc.stderr)
        help_txt = help_proc.stdout
        for pillar in (
            "Lifecycle:",
            "Health & Coverage:",
            "Layer 2.5 Transactions & Recall:",
            "Mechanical Rules Receipt:",
        ):
            self.assertIn(pillar, help_txt)
        visible_cmds = re.findall(r"(?m)^  ([a-z][a-z0-9_-]*)\b", help_txt)
        self.assertEqual(
            visible_cmds,
            ["activate", "deactivate", "uninstall", "doctor", "tx", "rules"],
            msg=f"Unexpected porcelain commands in --help:\n{help_txt}",
        )
        for hidden_cmd in ("hook", "exec", "page", "search", "rewind", "up", "card", "gain", "top", "__conformance"):
            self.assertNotRegex(help_txt, rf"(?m)^  {re.escape(hidden_cmd)}\b")

        # `--help-all` prints both the 6 porcelain commands and hidden plumbing commands
        all_proc = subprocess.run(
            [str(rust_bin), "--help-all"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(all_proc.returncode, 0, msg=all_proc.stderr)
        for expected_cmd in ("activate", "deactivate", "uninstall", "doctor", "tx", "rules", "hook", "exec", "page", "search", "rewind", "up", "card", "top"):
            self.assertRegex(all_proc.stdout, rf"(?m)^  {re.escape(expected_cmd)}\b")


if __name__ == "__main__":
    unittest.main()
