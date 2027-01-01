"""Comprehensive tests for VesperOS v1.5.0 First-Class Linux & Container Support.

Covers:
  - `BubblewrapSandboxRunner` cached live probe (pass/fail/timeout/non-linux/missing-bin)
  - `BubblewrapSandboxRunner` argv layout (`--unshare-net`, `--ro-bind / /`, `--dev /dev`, `--proc /proc`,
    `--die-with-parent`, writable `--bind` for cwd/tmp, and credential `--ro-bind` overlays placed strictly
    AFTER writable binds) + fail-closed `RuntimeError` + fake-`bwrap` SIGKILL timeout enforcement
  - `default_sandbox_runner()` across darwin, linux, and other platforms
  - `HealArbiter` `sandbox_fallback_policy` matrix (`auto | fail-closed | allow-unsafe` x interactive/unattended)
    and CLI options (`--sandbox-fallback`, `--mode`, `--runner`) on `heal_arbiter.py` and `vesper.py heal`
  - Pure-stdlib container memory helpers (`read_container_memory_limit_bytes`, `read_host_memory_bytes`,
    `recommended_max_workers`) for cgroup v2, v2 `max`, v1 numeric, and v1 unlimited sentinel
  - `NightwatchRacer` default `max_workers=None` clamping vs explicit caller override
  - `vesper doctor --json` reporting platform sandbox & memory fields without failing when `bwrap` is absent
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

adapters = load_vesper_module("vesper_kernel_adapters", "02_kernel/adapters.py")
heal_arbiter = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
nightwatch = load_vesper_module("vesper_nightwatch_racer", "contrib/labs/nightwatch_racer.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
HEAL_CLI = REPO_ROOT / "python" / "03_guards" / "heal_arbiter.py"


class _StubRunner(adapters.SandboxRunnerAdapter):
    def __init__(self, supported: bool) -> None:
        self._supported = supported

    def is_no_network_supported(self) -> bool:
        return self._supported

    def run(self, cmd, cwd, timeout_sec=30.0, no_network=False, env=None):
        return adapters.CommandResult(returncode=0, stdout="", stderr="", duration_sec=0.001)


class TestLinuxContainerSupport(unittest.TestCase):
    def test_bwrap_live_probe_pass_fail_cache_and_non_linux(self) -> None:
        # 1. Non-linux platform immediately returns False without running subprocess
        runner_mac = adapters.BubblewrapSandboxRunner()
        with mock.patch.object(adapters.sys, "platform", "darwin"), mock.patch.object(
            adapters.subprocess, "run"
        ) as m_run:
            self.assertFalse(runner_mac.is_no_network_supported())
            self.assertFalse(runner_mac.is_available())
            m_run.assert_not_called()

        # 2. Linux + bwrap found + live probe rc=0 -> True (cached to 1 subprocess call)
        runner_ok = adapters.BubblewrapSandboxRunner()
        with mock.patch.object(adapters.sys, "platform", "linux"), mock.patch.object(
            adapters.shutil, "which", return_value="/usr/bin/bwrap"
        ), mock.patch.object(
            adapters.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(args=[], returncode=0, stdout=b"", stderr=b""),
        ) as m_probe:
            self.assertTrue(runner_ok.is_no_network_supported())
            self.assertTrue(runner_ok.is_available())
            self.assertEqual(m_probe.call_count, 1)
            probe_argv = m_probe.call_args[0][0]
            self.assertEqual(probe_argv[0], "/usr/bin/bwrap")
            self.assertIn("--unshare-net", probe_argv)
            self.assertIn("--die-with-parent", probe_argv)

        # 3. Linux + bwrap exists via shutil.which, BUT live probe fails (e.g. AppArmor/userns denied) -> False!
        runner_denied = adapters.BubblewrapSandboxRunner()
        with mock.patch.object(adapters.sys, "platform", "linux"), mock.patch.object(
            adapters.shutil, "which", return_value="/usr/bin/bwrap"
        ), mock.patch.object(
            adapters.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(
                args=[], returncode=1, stdout=b"", stderr=b"bwrap: setting up uid map: Permission denied"
            ),
        ) as m_fail:
            self.assertFalse(runner_denied.is_no_network_supported())
            self.assertFalse(runner_denied.is_available())
            self.assertEqual(m_fail.call_count, 1)

        # 4. Linux + probe TimeoutExpired -> False
        runner_to = adapters.BubblewrapSandboxRunner()
        with mock.patch.object(adapters.sys, "platform", "linux"), mock.patch.object(
            adapters.shutil, "which", return_value="/usr/bin/bwrap"
        ), mock.patch.object(
            adapters.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["bwrap"], timeout=3.0)
        ):
            self.assertFalse(runner_to.is_no_network_supported())

        # 5. Fail-closed RuntimeError when run(..., no_network=True) on unsupported host
        with self.assertRaises(RuntimeError):
            runner_denied.run(["echo", "hi"], cwd=Path("."), no_network=True)

    def test_bwrap_argv_layout_credential_ro_overlay_order_and_killpg_timeout(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_bwrap_test_") as tmp:
            root = Path(tmp).resolve()
            fake_home = root / "home"
            fake_home.mkdir()
            # Create sensitive credential dirs & file inside fake_home (which lives inside writable cwd)
            for dname in (".ssh", ".aws", ".gnupg", ".kube"):
                (fake_home / dname).mkdir()
            (fake_home / ".netrc").write_text("machine example.com\n", encoding="utf-8")

            runner = adapters.BubblewrapSandboxRunner()
            with mock.patch.object(Path, "home", return_value=fake_home):
                argv = runner.build_bwrap_argv(
                    "/usr/bin/bwrap",
                    ["/bin/sh", "-c", "echo ok"],
                    cwd=fake_home,
                    env={"TMPDIR": str(root)},
                )

            self.assertEqual(argv[0], "/usr/bin/bwrap")
            self.assertIn("--unshare-net", argv)
            self.assertIn("--dev", argv)
            self.assertIn("--proc", argv)
            self.assertIn("--die-with-parent", argv)

            # Find --ro-bind / /
            ro_root_idx = None
            for i in range(len(argv) - 2):
                if argv[i : i + 3] == ["--ro-bind", "/", "/"]:
                    ro_root_idx = i
                    break
            self.assertIsNotNone(ro_root_idx, msg=argv)

            # Collect all writable --bind indices and credential --ro-bind indices
            bind_indices = [i for i, tok in enumerate(argv) if tok == "--bind"]
            self.assertTrue(bind_indices, msg=argv)
            last_bind_idx = max(bind_indices)
            self.assertIn(str(fake_home), argv)

            # Every existing sensitive credential path MUST appear as --ro-bind AFTER the last writable --bind
            sep_idx = argv.index("--")
            for rel in (".ssh", ".aws", ".gnupg", ".kube", ".netrc"):
                cred_str = str((fake_home / rel).resolve())
                found_idx = None
                for i in range(len(argv) - 2):
                    if argv[i : i + 3] == ["--ro-bind", cred_str, cred_str]:
                        found_idx = i
                        break
                self.assertIsNotNone(found_idx, msg=f"Missing --ro-bind for {rel} in {argv}")
                self.assertGreater(found_idx, last_bind_idx, msg=f"{rel} overlay must come after --bind: {argv}")
                self.assertLess(found_idx, sep_idx)

            self.assertEqual(argv[sep_idx + 1 :], ["/bin/sh", "-c", "echo ok"])

            # Test fake executable bwrap script for run() passthrough and SIGKILL timeout enforcement
            fake_bwrap = root / "fake_bwrap"
            fake_bwrap.write_text(
                f"#!{sys.executable}\n"
                "import json, sys, time\n"
                "argv = sys.argv[1:]\n"
                "sep = argv.index('--')\n"
                "inner = argv[sep + 1:]\n"
                "if inner == ['/bin/sh', '-c', 'true']:\n"
                "    sys.exit(0)\n"
                "if inner == ['--hang']:\n"
                "    time.sleep(10)\n"
                "print(json.dumps({'bwrap_args': argv[:sep], 'inner': inner}))\n",
                encoding="utf-8",
            )
            os.chmod(fake_bwrap, 0o755)
            live_runner = adapters.BubblewrapSandboxRunner(bwrap_binary=str(fake_bwrap))
            with mock.patch.object(adapters.sys, "platform", "linux"):
                self.assertTrue(live_runner.is_no_network_supported())
                res = live_runner.run(["echo", "sandboxed"], cwd=fake_home, no_network=True, timeout_sec=5.0)
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                parsed = json.loads(res.stdout)
                self.assertIn("--unshare-net", parsed["bwrap_args"])
                self.assertEqual(parsed["inner"], ["echo", "sandboxed"])

                to_res = live_runner.run(["--hang"], cwd=fake_home, no_network=True, timeout_sec=0.25)
                self.assertTrue(to_res.timed_out)
                self.assertEqual(to_res.returncode, 124)

    def test_default_sandbox_runner_platform_selection(self) -> None:
        with mock.patch.object(adapters.sys, "platform", "darwin"):
            self.assertIsInstance(adapters.default_sandbox_runner(), adapters.MacOsSandboxExecRunner)
        with mock.patch.object(adapters.sys, "platform", "linux"):
            self.assertIsInstance(adapters.default_sandbox_runner(), adapters.BubblewrapSandboxRunner)
        with mock.patch.object(adapters.sys, "platform", "freebsd14"):
            fallback = adapters.default_sandbox_runner()
            self.assertIsInstance(fallback, adapters.SandboxRunnerAdapter)
            self.assertFalse(fallback.is_no_network_supported())

    def test_heal_arbiter_sandbox_fallback_policy_matrix_and_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_heal_matrix_") as tmp:
            repo = Path(tmp)
            # Invalid fallback policy raises ValueError
            with self.assertRaises(ValueError):
                heal_arbiter.HealArbiter(repo, runner_adapter=_StubRunner(False), sandbox_fallback_policy="bogus")

            # Unattended + auto + probe False -> FAIL CLOSED RuntimeError
            with self.assertRaises(RuntimeError) as ctx_unatt:
                heal_arbiter.HealArbiter(
                    repo,
                    sandbox_no_net=None,
                    runner_adapter=_StubRunner(False),
                    sandbox_fallback_policy="auto",
                    unattended=True,
                )
            self.assertIn("fail-closed", str(ctx_unatt.exception).lower())

            # Unattended via VESPER_RUN_MODE env var + auto + probe False -> FAIL CLOSED
            with mock.patch.dict(os.environ, {"VESPER_RUN_MODE": "UNATTENDED"}):
                with self.assertRaises(RuntimeError):
                    heal_arbiter.HealArbiter(
                        repo,
                        sandbox_no_net=None,
                        runner_adapter=_StubRunner(False),
                        sandbox_fallback_policy="auto",
                        unattended=None,
                    )

            # Interactive + auto + probe False -> fallback allowed (`sandbox_no_net=False`)
            arb_int = heal_arbiter.HealArbiter(
                repo,
                sandbox_no_net=None,
                runner_adapter=_StubRunner(False),
                sandbox_fallback_policy="auto",
                unattended=False,
            )
            self.assertFalse(arb_int.sandbox_no_net)

            # Interactive + fail-closed + probe False -> FAIL CLOSED
            with self.assertRaises(RuntimeError):
                heal_arbiter.HealArbiter(
                    repo,
                    sandbox_no_net=None,
                    runner_adapter=_StubRunner(False),
                    sandbox_fallback_policy="fail-closed",
                    unattended=False,
                )

            # Unattended + allow-unsafe + probe False -> explicitly allowed (`sandbox_no_net=False`)
            arb_unsafe = heal_arbiter.HealArbiter(
                repo,
                sandbox_no_net=None,
                runner_adapter=_StubRunner(False),
                sandbox_fallback_policy="allow-unsafe",
                unattended=True,
            )
            self.assertFalse(arb_unsafe.sandbox_no_net)

            # Unattended + auto + probe True -> sandbox enabled
            arb_ok = heal_arbiter.HealArbiter(
                repo,
                sandbox_no_net=None,
                runner_adapter=_StubRunner(True),
                sandbox_fallback_policy="auto",
                unattended=True,
            )
            self.assertTrue(arb_ok.sandbox_no_net)

            # CLI flags on heal_arbiter.py and vesper.py heal fail closed when runner=bwrap on macOS or probe fails
            finding_path = repo / "finding.json"
            finding_path.write_text(json.dumps({"id": "T1"}), encoding="utf-8")
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            p_ha = subprocess.run(
                [
                    sys.executable, "-B", str(HEAL_CLI),
                    "--repo", str(repo),
                    "--finding", str(finding_path),
                    "--runner", "bwrap",
                    "--mode", "unattended",
                    "--sandbox-fallback", "fail-closed",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            if not adapters.BubblewrapSandboxRunner().is_no_network_supported():
                self.assertEqual(p_ha.returncode, 2)
                self.assertIn("fail-closed", p_ha.stderr.lower())

            p_vesper_heal = subprocess.run(
                [
                    sys.executable, "-B", str(VESPER_CLI),
                    "heal",
                    "--repo", str(repo),
                    "--finding", str(finding_path),
                    "--runner", "bwrap",
                    "--mode", "unattended",
                    "--sandbox-fallback", "fail-closed",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            if not adapters.BubblewrapSandboxRunner().is_no_network_supported():
                self.assertEqual(p_vesper_heal.returncode, 1)
                err_json = json.loads(p_vesper_heal.stdout)
                self.assertFalse(err_json["ok"])
                self.assertIn("fail-closed", err_json["error"].lower())

    def test_container_memory_helpers_and_recommended_max_workers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_cgroup_test_") as tmp:
            root = Path(tmp)
            v2 = root / "memory.max"
            v1 = root / "memory.limit_in_bytes"
            meminfo = root / "meminfo"

            # 1. cgroup v2 numeric
            v2.write_text(f"{1024 * 1024 * 1024}\n", encoding="utf-8")
            self.assertEqual(adapters.read_container_memory_limit_bytes(v2, v1), 1024 * 1024 * 1024)
            self.assertEqual(
                adapters.recommended_max_workers(
                    default=5, per_worker_mb=512, cgroup_v2_path=v2, cgroup_v1_path=v1, host_memory_bytes=16 * 1024**3
                ),
                2,
            )

            # 2. cgroup v2 "max" falls back to cgroup v1 numeric
            v2.write_text("max\n", encoding="utf-8")
            v1.write_text(f"{1536 * 1024 * 1024}\n", encoding="utf-8")
            self.assertEqual(adapters.read_container_memory_limit_bytes(v2, v1), 1536 * 1024 * 1024)
            self.assertEqual(
                adapters.recommended_max_workers(
                    default=5, per_worker_mb=512, cgroup_v2_path=v2, cgroup_v1_path=v1, host_memory_bytes=16 * 1024**3
                ),
                3,
            )

            # 3. cgroup v1 unlimited sentinel >= (1 << 60) ignored -> returns None
            v1.write_text("9223372036854771712\n", encoding="utf-8")
            self.assertIsNone(adapters.read_container_memory_limit_bytes(v2, v1))

            # 4. Tiny container (256 MB) always clamps to floor 1
            v2.write_text(f"{256 * 1024 * 1024}\n", encoding="utf-8")
            self.assertEqual(
                adapters.recommended_max_workers(
                    default=5, per_worker_mb=512, cgroup_v2_path=v2, cgroup_v1_path=v1, host_memory_bytes=16 * 1024**3
                ),
                1,
            )

            # 5. Large container caps at default=5
            v2.write_text(f"{8 * 1024**3}\n", encoding="utf-8")
            self.assertEqual(
                adapters.recommended_max_workers(
                    default=5, per_worker_mb=512, cgroup_v2_path=v2, cgroup_v1_path=v1, host_memory_bytes=16 * 1024**3
                ),
                5,
            )

            # 6. /proc/meminfo parsing
            meminfo.write_text("MemTotal:        4194304 kB\nMemFree:         2097152 kB\n", encoding="utf-8")
            self.assertEqual(adapters.read_host_memory_bytes(meminfo), 4194304 * 1024)

    def test_nightwatch_racer_default_clamping_vs_explicit_max_workers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_nw_clamp_") as tmp:
            tmp_path = Path(tmp)
            db_path = tmp_path / "brain.db"
            racer = nightwatch.NightwatchRacer(db_path)
            try:
                cmd_ok = (
                    sys.executable, "-B", "-c",
                    "import json, os; print(json.dumps({'branch_id': os.environ['VESPER_BRANCH_ID'], 'ok': True}))",
                )
                branches = [
                    nightwatch.BranchSpec(f"b{i}", command=cmd_ok)
                    for i in range(1, 5)
                ]
                def _oracle(cand, _wd):
                    if cand.get("__known_defect_injected__"):
                        return {"passed": False, "invariants_passed": 0, "objective_score": 0.0}
                    return {"passed": True, "invariants_passed": 1, "objective_score": 0.9}

                with mock.patch.object(nightwatch, "_default_recommended_max_workers", return_value=2) as m_rec:
                    res = racer.run_blind_race(
                        contract_id="c1",
                        lane="infra_ops",
                        branches=branches,
                        oracle_fn=_oracle,
                        output_root=tmp_path / "out_default",
                        parallel=True,
                        max_workers=None,
                    )
                    self.assertEqual(res["status"], nightwatch.STATUS_COMPLETED)
                    self.assertEqual(m_rec.call_count, 1)

                with mock.patch.object(nightwatch, "_default_recommended_max_workers", return_value=1) as m_rec2:
                    res2 = racer.run_blind_race(
                        contract_id="c2",
                        lane="infra_ops",
                        branches=branches,
                        oracle_fn=_oracle,
                        output_root=tmp_path / "out_explicit",
                        parallel=True,
                        max_workers=3,
                    )
                    self.assertEqual(res2["status"], nightwatch.STATUS_COMPLETED)
                    m_rec2.assert_not_called()
            finally:
                racer.close()

    def test_vesper_doctor_reports_platform_sandbox_and_memory_fields(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, "-B", str(VESPER_CLI), "doctor", "--json"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)
        doc = json.loads(proc.stdout)
        self.assertTrue(doc["ok"], msg=doc)
        self.assertIn("bwrap", doc["checks"]["adapters"])
        self.assertFalse(doc["checks"]["adapters"]["bwrap"]["required"])

        rt = doc["checks"]["runtime_environment"]
        self.assertIn(rt["default_sandbox_runner"], ("MacOsSandboxExecRunner", "BubblewrapSandboxRunner"))
        self.assertIsInstance(rt["sandbox_no_net_supported"], bool)
        self.assertIsInstance(rt["bwrap_available"], bool)
        self.assertIsInstance(rt["bwrap_live_probe"], bool)
        self.assertIn("cgroup_memory_limit_bytes", rt)
        self.assertIn("host_memory_bytes", rt)
        self.assertIsInstance(rt["recommended_max_workers"], int)
        self.assertGreaterEqual(rt["recommended_max_workers"], 1)


if __name__ == "__main__":
    unittest.main()
