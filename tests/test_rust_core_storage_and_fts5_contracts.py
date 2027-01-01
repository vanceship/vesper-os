"""Permanent pure-ASCII regression suite locking all 15 VesperOS v0.0.10 (M0) QA fixes (01..15).

Designed to run unconditionally and cache-independently on GitHub-hosted Ubuntu Python 3.9/3.11/3.12
runners, while also executing live compiled Rust CLI checks locally whenever an offline Cargo cache is
available (using an ephemeral `CARGO_TARGET_DIR` if `target/release/vesper` is not prebuilt, so zero
`target/` residue is left behind).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module


class TestV40M0QaFixes(unittest.TestCase):
    def test_00_self_file_is_pure_ascii(self) -> None:
        raw = Path(__file__).read_bytes()
        self.assertEqual([b for b in raw if b >= 128], [])

    def test_01_atomic_file_ownership_and_secure_ancestors_contract(self) -> None:
        src = (REPO_ROOT / "crates" / "vesper-core" / "src" / "fs_safe.rs").read_text(encoding="ascii")
        self.assertIn("DirBuilderExt", src)
        self.assertIn("builder.mode(0o700)", src)
        self.assertIn("libc::O_NOFOLLOW | libc::O_NONBLOCK", src)
        self.assertIn("tmp_file.set_permissions(fs::Permissions::from_mode(0o600))", src)
        # Ensure `opts.open(&tmp_path)` occurs outside `write_res` closure so colliding temp files are never unlinked.
        open_pos = src.index("let mut tmp_file = opts")
        closure_pos = src.index("let write_res = (|| -> Result<(), CoreError>")
        self.assertLess(open_pos, closure_pos)

    def test_02_event_log_corruption_recovery_flock_and_exhaustion_contract(self) -> None:
        src = (REPO_ROOT / "crates" / "vesper-core" / "src" / "events.rs").read_text(encoding="ascii")
        self.assertIn("libc::flock", src)
        self.assertIn("libc::LOCK_EX", src)
        self.assertIn("libc::LOCK_SH", src)
        self.assertIn("reader.read_until(b'\\n', &mut line)", src)
        self.assertIn("serde_json::from_slice(&line)", src)
        self.assertIn("high_water.checked_add(1)", src)
        self.assertIn("event sequence exhausted", src)

    def test_03_atomic_dual_fts5_transaction_contract(self) -> None:
        src = (REPO_ROOT / "crates" / "vesper-core" / "src" / "db.rs").read_text(encoding="ascii")
        self.assertIn("self.conn.unchecked_transaction()?", src)
        self.assertIn("transaction.commit()?", src)

    def test_04_exact_i128_signed_net_saved_breakdown_contract(self) -> None:
        pol_src = (REPO_ROOT / "crates" / "vesper-core" / "src" / "policy.rs").read_text(encoding="ascii")
        hud_src = (REPO_ROOT / "crates" / "vesper-hud" / "src" / "lib.rs").read_text(encoding="ascii")
        self.assertIn("10 * i128::from(uncached_saved_tokens)", pol_src)
        self.assertIn("5 * weighted_tenths.signum()", pol_src)
        self.assertNotIn("weighted.round() as i64", pol_src)
        self.assertIn("-(i128::from(rep.savings.recall_spent_tokens) + i128::from(rep.savings.retry_penalty_tokens))", hud_src)

    def test_05_malformed_hook_payload_strict_type_validation_contract(self) -> None:
        src = (REPO_ROOT / "crates" / "vesper-guard" / "src" / "lib.rs").read_text(encoding="ascii")
        self.assertIn("expected string hook field", src)
        self.assertIn("expected object hook field", src)
        self.assertIn("expected boolean hook field", src)
        self.assertIn('return Err("unsupported hook event")', src)

    def test_06_and_07_rust_cli_hook_usage_and_pager_cas_contract(self) -> None:
        src = (REPO_ROOT / "crates" / "vesper" / "src" / "main.rs").read_text(encoding="ascii")
        self.assertIn("error: unknown hook host", src)
        self.assertIn("ExitCode::from(2)", src)
        self.assertIn("PassthroughContext", src)
        self.assertIn("io::stdout().is_terminal()", src)
        self.assertIn("pager_store()", src)
        self.assertIn("--raw cannot be combined with --lines or --grep", src)

    def test_08_archived_lab_commands_emit_clear_error_when_labs_absent(self) -> None:
        handlers = load_vesper_module("vesper_m0_qa_handlers", "02_kernel/_cli_handlers.py")
        self.assertTrue(hasattr(handlers, "ArchivedLabUnavailable"))
        self.assertEqual(getattr(handlers.ArchivedLabUnavailable, "exit_code", None), 2)

        with tempfile.TemporaryDirectory(prefix="vesper_wheel_nolabs_") as tmp:
            fake_root = Path(tmp)
            orig_root = handlers.REPO_ROOT
            try:
                handlers.REPO_ROOT = fake_root
                with self.assertRaises(handlers.ArchivedLabUnavailable) as ctx:
                    handlers._load_repo_module("jit_crystallizer")
                msg = str(ctx.exception).lower()
                self.assertIn("archived", msg)
                self.assertIn("source checkout", msg)
            finally:
                handlers.REPO_ROOT = orig_root

    def test_09_privacy_lint_ignores_cargo_target_dep_info_d_files(self) -> None:
        priv = load_vesper_module("vesper_m0_qa_priv", "03_guards/privacy_lint.py")
        fake_user_path = "/" + "Users" + "/" + "alice_realbox" + "/workspace/src/lib.rs"

        with tempfile.TemporaryDirectory(prefix="vesper_cargo_d_lint_") as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.0.10"\n', encoding="ascii")
            tdir = root / "target"
            (tdir / "debug" / "deps").mkdir(parents=True)
            (tdir / "CACHEDIR.TAG").write_text("Signature: 8a477f597d28d172789f06886806bc55\n", encoding="ascii")
            (tdir / "debug" / "deps" / "demo.d").write_text(f"target/debug/demo: {fake_user_path}\n", encoding="ascii")

            rep_clean = priv.scan_repository(root).to_dict()
            self.assertTrue(rep_clean["ok"], msg=rep_clean)
            self.assertEqual(rep_clean["violation_count"], 0)

            # A regular source file outside target/ with the same path must still be flagged.
            (root / "leak.rs").write_text(f"// {fake_user_path}\n", encoding="ascii")
            rep_leak = priv.scan_repository(root).to_dict()
            self.assertFalse(rep_leak["ok"])
            self.assertGreaterEqual(rep_leak["violation_count"], 1)

    def test_10_g8_vector_pi022_isolates_g8_write_rule_from_g3(self) -> None:
        doc = json.loads((REPO_ROOT / "conformance" / "policy_ir_vectors.json").read_text(encoding="ascii"))
        pi022 = next(v for v in doc["vectors"] if v["id"] == "PI-022")
        self.assertEqual(pi022["hook_tool"], "Write")
        self.assertEqual(pi022["hook_input"]["file_path"], "$WS/deploy/prod.yaml")
        self.assertEqual(pi022["expect"]["reason_contains"], "[G8:CRYSTALLIZED_RULE_VIOLATION]")

    def test_11_run_oracle_rust_bin_strict_differential_catches_mismatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_fake_rust_") as tmp:
            fake_bin = Path(tmp) / "vesper"
            fake_bin.write_text(
                "#!/bin/sh\n"
                'printf \'%s\\n\' \'{"decision":"qa_mismatch","hookSpecificOutput":{"permissionDecision":"qa_mismatch"}}\'\n',
                encoding="ascii",
            )
            fake_bin.chmod(0o700)
            proc = subprocess.run(
                [sys.executable, "-B", str(REPO_ROOT / "conformance" / "run_oracle.py"), "--json", "--rust-bin", str(fake_bin)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            rep = json.loads(proc.stdout)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("[rust]" in f for f in rep["failures"]), msg=rep["failures"][:5])

    def test_12_cargo_toml_declares_honest_msrv_1_88_plus(self) -> None:
        cargo_txt = (REPO_ROOT / "Cargo.toml").read_text(encoding="ascii")
        m = re.search(r'^rust-version\s*=\s*"(\d+)\.(\d+)"', cargo_txt, re.M)
        self.assertIsNotNone(m, msg="Missing explicit workspace rust-version in Cargo.toml")
        assert m is not None
        self.assertGreaterEqual((int(m.group(1)), int(m.group(2))), (1, 88))

    def test_13_cache_independent_cargo_lock_and_test_gate(self) -> None:
        deny_txt = (REPO_ROOT / "deny.toml").read_text(encoding="ascii")
        banned = set(re.findall(r'\{\s*name\s*=\s*"([^"]+)"\s*\}', deny_txt))
        self.assertEqual(len(banned), 11)

        lock_txt = (REPO_ROOT / "Cargo.lock").read_text(encoding="ascii")
        locked_pkgs = set(re.findall(r'^name = "([^"]+)"$', lock_txt, re.M))
        self.assertEqual(locked_pkgs.intersection(banned), set())
        self.assertTrue(
            {"vesper-core", "vesper-guard", "vesper-ctx", "vesper-hud", "vesper"}.issubset(locked_pkgs)
        )

        m0_test_txt = (REPO_ROOT / "tests" / "test_conformance_oracle_and_rust_workspace.py").read_text(encoding="ascii")
        self.assertNotIn('".cargo" / "registry" / "cache"', m0_test_txt)
        self.assertIn("Cargo.lock", m0_test_txt)

    def test_14_ci_workflows_enforce_no_index_59_files_0_0_10_and_labs(self) -> None:
        for wf_rel in (".github/workflows/ci.yml", ".github/workflows/macos-ci.yml"):
            txt = (REPO_ROOT / wf_rel).read_text(encoding="utf-8")
            self.assertIn("--no-index", txt, msg=wf_rel)
            self.assertIn("discover -s contrib/labs/tests", txt, msg=wf_rel)
            self.assertIn('d["version"] == "0.0.14"', txt, msg=wf_rel)
            self.assertRegex(txt, r"scanned\s*==\s*61", msg=wf_rel)

    def test_15_honest_m0_release_and_manifest_claims(self) -> None:
        for manifest_rel in ("Cargo.toml", "crates/vesper/Cargo.toml"):
            mtxt = (REPO_ROOT / manifest_rel).read_text(encoding="ascii")
            self.assertNotRegex(mtxt, r"(?i)sub-2ms", msg=manifest_rel)

        readme_en = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("optional strict Rust hook comparison", readme_en)
        self.assertIn("Apache-2.0", readme_en)
        self.assertIn("reports remaining parity differences", changelog)

    def test_16_live_rust_cli_qa_probes_when_offline_cargo_cache_available(self) -> None:
        env_bin = os.environ.get("VESPER_PREBUILT_RUST_BIN", "").strip()
        prebuilt = REPO_ROOT / "target" / "release" / "vesper"
        tmp_target_dir = None
        if env_bin and Path(env_bin).expanduser().is_file() and os.access(str(Path(env_bin).expanduser()), os.X_OK):
            vesper_bin = Path(env_bin).expanduser().resolve()
        elif prebuilt.is_file():
            vesper_bin = prebuilt
        else:
            cargo_bin = Path.home() / ".cargo" / "bin" / "cargo"
            if not cargo_bin.is_file():
                found = shutil.which("cargo")
                if not found:
                    raise unittest.SkipTest("Cargo binary not installed on this runner")
                cargo_bin = Path(found)
            cache_dir = Path.home() / ".cargo" / "registry" / "cache"
            if not cache_dir.is_dir() or not any(cache_dir.rglob("*.crate")):
                raise unittest.SkipTest("Offline Cargo crate cache not populated on this runner")
            tmp_target_dir = tempfile.TemporaryDirectory(prefix="vesper_qa_rust_target_")
            self.addCleanup(tmp_target_dir.cleanup)
            tpath = Path(tmp_target_dir.name)
            bproc = subprocess.run(
                [str(cargo_bin), "build", "--release", "--offline"],
                cwd=str(REPO_ROOT),
                env={**os.environ, "CARGO_TARGET_DIR": str(tpath)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bproc.returncode, 0, msg=bproc.stderr)
            vesper_bin = tpath / "release" / "vesper"

        # Fix 06: missing/unknown hook host exits 2 with empty stdout
        for bad_args in (["hook"], ["hook", "malformed-host"], ["hook", "--version"]):
            p = subprocess.run([str(vesper_bin), *bad_args], input=b"{}", capture_output=True, check=False)
            self.assertEqual(p.returncode, 2, msg=bad_args)
            self.assertEqual(p.stdout, b"")
            self.assertTrue(p.stderr)

        # Fix 05: malformed field types fail closed with deny
        for bad_doc in (b'{"schema_version":1}', b'{"event":"Unknown"}', b'{"tool_input":"str"}', b'{"tool_input":{"command":9}}'):
            p = subprocess.run([str(vesper_bin), "hook", "claude"], input=bad_doc, capture_output=True, check=False)
            self.assertEqual(p.returncode, 0)
            self.assertIn(b"deny", p.stdout)

        # Fix 07: exec fold + lossless CAS page recall + passthrough locks
        with tempfile.TemporaryDirectory(prefix="vesper_qa_cas_") as st_dir:
            env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "VESPER_STATE_DIR": st_dir, "VESPER_PASSTHROUGH": "0"}
            script = "for i in range(85): print(f'row_{i+1:03d}')"
            ep = subprocess.run([str(vesper_bin), "exec", sys.executable, "-B", "-c", script], env=env, capture_output=True, check=False)
            self.assertEqual(ep.returncode, 0)
            m = re.search(rb"ref: ([0-9a-f]{64})", ep.stdout)
            self.assertIsNotNone(m, msg=ep.stdout)
            assert m is not None
            ref = m.group(1).decode("ascii")
            rp = subprocess.run([str(vesper_bin), "page", ref, "--lines", "2:4"], env=env, capture_output=True, check=False)
            self.assertEqual(rp.returncode, 0)
            self.assertEqual(rp.stdout, b"row_002\nrow_003\nrow_004\n")


if __name__ == "__main__":
    unittest.main()
