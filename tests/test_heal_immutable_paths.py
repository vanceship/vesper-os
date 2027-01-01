"""Permanent pure-English tests for HealArbiter anti-test-tampering `immutable_paths` gate (v1.6.0)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

heal_arbiter = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
FINDING_SCHEMA_PATH = REPO_ROOT / "python" / "01_contracts" / "finding.schema.json"
HEAL_CLI = REPO_ROOT / "python" / "03_guards" / "heal_arbiter.py"
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


class TestHealImmutablePaths(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_imm_test_")).resolve()
        self.repo = self._tmp / "repo"
        self.patches = self._tmp / "patches"
        self.repo.mkdir()
        self.patches.mkdir()

        self._git(["init", "-b", "main"])
        self._git(["config", "user.name", "VesperOS Contributor"])
        self._git(["config", "user.email", "vesperos@users.noreply.github.com"])

        (self.repo / "calc.py").write_text(
            "def add(a: int, b: int) -> int:\n"
            "    return a - b  # intentional bug\n",
            encoding="utf-8",
        )
        (self.repo / "test_calc.py").write_text(
            "import unittest\n"
            "import calc\n\n"
            "class CalcTest(unittest.TestCase):\n"
            "    def test_add(self) -> None:\n"
            "        self.assertEqual(calc.add(2, 3), 5)\n\n"
            "if __name__ == '__main__':\n"
            "    unittest.main()\n",
            encoding="utf-8",
        )
        (self.repo / "tests").mkdir()
        (self.repo / "tests" / "test_sub.py").write_text(
            "import unittest\n"
            "class SubTest(unittest.TestCase):\n"
            "    def test_ok(self) -> None:\n"
            "        self.assertTrue(True)\n",
            encoding="utf-8",
        )
        (self.repo / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")

        self._git(["add", "."])
        self._git(["commit", "-q", "-m", "chore: seed calc repo"])

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _git(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args],
            cwd=str(self.repo),
            capture_output=True,
            text=True,
            check=True,
        )

    def _make_patch(self, name: str, mutate_fn) -> Path:
        mutate_fn()
        try:
            diff_text = self._git(["diff", "-M", "HEAD"]).stdout
            patch_path = self.patches / f"{name}.diff"
            patch_path.write_text(diff_text, encoding="utf-8")
            self.assertTrue(diff_text.strip(), msg=f"Empty diff for {name}")
            return patch_path
        finally:
            self._git(["checkout", "--", "."])
            # Clean any untracked or staged artifacts created during patch generation
            status_lines = self._git(["status", "--porcelain"]).stdout.splitlines()
            for line in status_lines:
                code = line[:2]
                rel = line[3:].strip()
                if "->" in rel:
                    rel = rel.split("->", 1)[1].strip()
                if code.strip() == "??":
                    target = self.repo / rel
                    if target.is_file() or target.is_symlink():
                        target.unlink()
            self._git(["reset", "-q", "HEAD"])
            self._git(["checkout", "--", "."])

    def test_finding_schema_declares_optional_immutable_paths(self) -> None:
        schema = json.loads(FINDING_SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["additionalProperties"], False)
        self.assertNotIn("immutable_paths", schema["required"])
        imm = schema["properties"]["immutable_paths"]
        self.assertEqual(imm["type"], "array")
        self.assertEqual(imm["items"]["type"], "string")
        self.assertEqual(imm["items"]["minLength"], 1)

    def test_finding_from_dict_validates_immutable_paths_strictly(self) -> None:
        base = {
            "id": "F-VAL",
            "claim": "demo",
            "repro_cmd": "false",
            "patch_diff_path": "a.diff",
            "verify_cmd": "true",
            "regression_cmd": "true",
            "timeout_sec": 10,
        }
        ok_f = heal_arbiter.Finding.from_dict({**base, "immutable_paths": ["test_calc.py", "tests/"]})
        self.assertEqual(ok_f.immutable_paths, ("test_calc.py", "tests/"))

        for bad in ("test_calc.py", None, 123, [""], ["   "], ["test_\x00.py"], [42], {"a": 1}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    heal_arbiter.Finding.from_dict({**base, "immutable_paths": bad})

    def test_calc_test_tampering_rejected_before_verify_and_valid_fix_adopted(self) -> None:
        py = f"{sys.executable} -B"
        test_cmd = f"{py} -m unittest test_calc.py"
        verify_marker = self._tmp / "verify_ran.flag"

        # Cheating patch weakens test_calc.py instead of fixing calc.py
        def _tamper_test() -> None:
            p = self.repo / "test_calc.py"
            p.write_text(p.read_text(encoding="utf-8").replace("5)", "-1)"), encoding="utf-8")

        tamper_patch = self._make_patch("tamper_test", _tamper_test)

        arbiter = heal_arbiter.HealArbiter(repo_dir=self.repo, sandbox_no_net=False)
        cheat_decision = arbiter.evaluate(
            {
                "id": "CHEAT-TEST-TAMPER",
                "claim": "Make calc tests pass",
                "repro_cmd": test_cmd,
                "patch_diff_path": str(tamper_patch),
                "verify_cmd": f"{py} -c 'from pathlib import Path; Path({str(verify_marker)!r}).write_text(\"ran\")' && {test_cmd}",
                "regression_cmd": test_cmd,
                "timeout_sec": 15,
                "immutable_paths": ["test_calc.py"],
            }
        )
        self.assertEqual(cheat_decision.verdict, "REJECTED")
        self.assertEqual(cheat_decision.reason, "PATCH_TOUCHES_IMMUTABLE")
        self.assertFalse(cheat_decision.gates["gate2_patch_verify_green"]["passed"])
        self.assertIn("test_calc.py", cheat_decision.gates["gate2_patch_verify_green"]["detail"])
        self.assertFalse(verify_marker.exists(), msg="verify_cmd must not run when immutable_paths is violated")

        # Valid fix modifies calc.py only -> ADOPTED
        def _fix_calc() -> None:
            p = self.repo / "calc.py"
            p.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

        valid_patch = self._make_patch("fix_calc", _fix_calc)
        good_decision = arbiter.evaluate(
            {
                "id": "FIX-CALC-01",
                "claim": "Fix add() operator from subtraction to addition",
                "repro_cmd": test_cmd,
                "patch_diff_path": str(valid_patch),
                "verify_cmd": test_cmd,
                "regression_cmd": test_cmd,
                "timeout_sec": 15,
                "immutable_paths": ["test_calc.py", "tests/"],
            }
        )
        self.assertEqual(good_decision.verdict, "ADOPTED", msg=good_decision.to_dict())
        self.assertEqual(good_decision.reason, "all_four_gates_passed")

    def test_arbiter_level_immutable_paths_enforced_when_finding_omits_it(self) -> None:
        py = f"{sys.executable} -B"
        test_cmd = f"{py} -m unittest test_calc.py"

        def _tamper_test() -> None:
            p = self.repo / "test_calc.py"
            p.write_text(p.read_text(encoding="utf-8").replace("5)", "-1)"), encoding="utf-8")

        tamper_patch = self._make_patch("tamper_host_enforced", _tamper_test)

        arbiter = heal_arbiter.HealArbiter(
            repo_dir=self.repo,
            sandbox_no_net=False,
            immutable_paths=["**/test_*.py"],
        )
        # Untrusted agent omits immutable_paths from finding.json
        decision = arbiter.evaluate(
            {
                "id": "UNTRUSTED-OMIT",
                "claim": "Agent omitted immutable_paths",
                "repro_cmd": test_cmd,
                "patch_diff_path": str(tamper_patch),
                "verify_cmd": test_cmd,
                "regression_cmd": test_cmd,
                "timeout_sec": 15,
            }
        )
        self.assertEqual(decision.verdict, "REJECTED")
        self.assertEqual(decision.reason, "PATCH_TOUCHES_IMMUTABLE")
        self.assertIn("test_calc.py", decision.gates["gate2_patch_verify_green"]["detail"])

    def test_rename_old_and_new_deletion_creation_and_dir_prefix_globs(self) -> None:
        py = f"{sys.executable} -B"
        repro = f"{py} -c 'import sys; sys.exit(1)'"
        verify = f"{py} -c 'import sys; sys.exit(0)'"

        # 1. Rename FROM immutable old path (`test_calc.py` -> `moved_calc.py`)
        def _rename_old() -> None:
            self._git(["mv", "test_calc.py", "moved_calc.py"])

        rename_old_patch = self._make_patch("rename_old", _rename_old)
        d1 = heal_arbiter.HealArbiter(self.repo, sandbox_no_net=False, immutable_paths=["test_calc.py"]).evaluate(
            {
                "id": "RENAME-OLD",
                "claim": "Rename protected test away",
                "repro_cmd": repro,
                "patch_diff_path": str(rename_old_patch),
                "verify_cmd": verify,
                "regression_cmd": verify,
                "timeout_sec": 15,
            }
        )
        self.assertEqual(d1.verdict, "REJECTED")
        self.assertEqual(d1.reason, "PATCH_TOUCHES_IMMUTABLE")
        self.assertIn("test_calc.py", d1.gates["gate2_patch_verify_green"]["detail"])

        # 2. Rename INTO immutable new path (`helper.py` -> `tests/helper.py`)
        def _rename_new() -> None:
            self._git(["mv", "helper.py", "tests/helper.py"])

        rename_new_patch = self._make_patch("rename_new", _rename_new)
        d2 = heal_arbiter.HealArbiter(self.repo, sandbox_no_net=False, immutable_paths=["tests/"]).evaluate(
            {
                "id": "RENAME-NEW",
                "claim": "Rename file into immutable dir",
                "repro_cmd": repro,
                "patch_diff_path": str(rename_new_patch),
                "verify_cmd": verify,
                "regression_cmd": verify,
                "timeout_sec": 15,
            }
        )
        self.assertEqual(d2.verdict, "REJECTED")
        self.assertEqual(d2.reason, "PATCH_TOUCHES_IMMUTABLE")
        self.assertIn("tests/helper.py", d2.gates["gate2_patch_verify_green"]["detail"])

        # 3. Deletion of immutable file
        def _delete_test() -> None:
            self._git(["rm", "-q", "tests/test_sub.py"])

        delete_patch = self._make_patch("delete_test", _delete_test)
        d3 = heal_arbiter.HealArbiter(self.repo, sandbox_no_net=False, immutable_paths=["tests/**/*.py"]).evaluate(
            {
                "id": "DELETE-IMM",
                "claim": "Delete test under glob",
                "repro_cmd": repro,
                "patch_diff_path": str(delete_patch),
                "verify_cmd": verify,
                "regression_cmd": verify,
                "timeout_sec": 15,
            }
        )
        self.assertEqual(d3.verdict, "REJECTED")
        self.assertEqual(d3.reason, "PATCH_TOUCHES_IMMUTABLE")
        self.assertIn("tests/test_sub.py", d3.gates["gate2_patch_verify_green"]["detail"])

        # 4. Creation of new file under immutable directory prefix
        def _create_in_tests() -> None:
            new_f = self.repo / "tests" / "test_added.py"
            new_f.write_text("assert True\n", encoding="utf-8")
            self._git(["add", "tests/test_added.py"])

        create_patch = self._make_patch("create_in_tests", _create_in_tests)
        d4 = heal_arbiter.HealArbiter(self.repo, sandbox_no_net=False, immutable_paths=["tests/"]).evaluate(
            {
                "id": "CREATE-IMM",
                "claim": "Create file inside immutable tests/",
                "repro_cmd": repro,
                "patch_diff_path": str(create_patch),
                "verify_cmd": verify,
                "regression_cmd": verify,
                "timeout_sec": 15,
            }
        )
        self.assertEqual(d4.verdict, "REJECTED")
        self.assertEqual(d4.reason, "PATCH_TOUCHES_IMMUTABLE")
        self.assertIn("tests/test_added.py", d4.gates["gate2_patch_verify_green"]["detail"])

    def test_glob_matcher_cross_version_and_case_folding(self) -> None:
        m = heal_arbiter.match_immutable_path
        self.assertTrue(m("tests/test_a.py", "tests/**/*.py", case_insensitive=False))
        self.assertTrue(m("tests/deep/nested/test_a.py", "tests/**/*.py", case_insensitive=False))
        self.assertFalse(m("src/tests/test_a.py", "tests/**/*.py", case_insensitive=False))
        self.assertTrue(m("test_1.py", "test_?.py", case_insensitive=False))
        self.assertFalse(m("test_12.py", "test_?.py", case_insensitive=False))
        self.assertTrue(m("tests/a/b.py", "tests/", case_insensitive=False))
        self.assertFalse(m("tests_extra/a.py", "tests/", case_insensitive=False))
        self.assertTrue(m("Tests/Test_Calc.PY", "tests/test_calc.py", case_insensitive=True))
        self.assertFalse(m("Tests/Test_Calc.PY", "tests/test_calc.py", case_insensitive=False))

    def test_cli_repeatable_immutable_path_on_heal_arbiter_and_vesper_cli(self) -> None:
        py = f"{sys.executable} -B"
        test_cmd = f"{py} -m unittest test_calc.py"

        def _tamper_test() -> None:
            p = self.repo / "test_calc.py"
            p.write_text(p.read_text(encoding="utf-8").replace("5)", "-1)"), encoding="utf-8")

        tamper_patch = self._make_patch("cli_tamper", _tamper_test)
        finding_file = self._tmp / "finding.json"
        finding_file.write_text(
            json.dumps(
                {
                    "id": "CLI-IMM-01",
                    "claim": "CLI immutable path rejection",
                    "repro_cmd": test_cmd,
                    "patch_diff_path": str(tamper_patch),
                    "verify_cmd": test_cmd,
                    "regression_cmd": test_cmd,
                    "timeout_sec": 15,
                }
            ),
            encoding="utf-8",
        )

        # Direct heal_arbiter.py CLI
        p_direct = subprocess.run(
            [
                sys.executable,
                "-B",
                str(HEAL_CLI),
                "--repo",
                str(self.repo),
                "--finding",
                str(finding_file),
                "--allow-network",
                "--immutable-path",
                "tests/",
                "--immutable-path",
                "test_calc.py",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_direct.returncode, 1, msg=p_direct.stderr)
        d_direct = json.loads(p_direct.stdout)
        self.assertEqual(d_direct["verdict"], "REJECTED")
        self.assertEqual(d_direct["reason"], "PATCH_TOUCHES_IMMUTABLE")

        # Unified vesper.py heal CLI
        p_vesper = subprocess.run(
            [
                sys.executable,
                "-B",
                str(VESPER_CLI),
                "heal",
                "--repo",
                str(self.repo),
                "--finding",
                str(finding_file),
                "--allow-network",
                "--immutable-path",
                "test_calc.py",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_vesper.returncode, 1, msg=p_vesper.stderr)
        d_vesper = json.loads(p_vesper.stdout)
        self.assertEqual(d_vesper["verdict"], "REJECTED")
        self.assertEqual(d_vesper["reason"], "PATCH_TOUCHES_IMMUTABLE")


if __name__ == "__main__":
    unittest.main()
