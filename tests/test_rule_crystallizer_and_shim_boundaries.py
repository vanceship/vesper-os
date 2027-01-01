"""Permanent pure-English regression tests for the 8 VesperOS v1.6.0 Codex QA defect fixes.

100% Python 3.9+ stdlib, pure English (zero CJK), zero personal paths or secrets:
  - QA-01: `01_contracts/finding.schema.json` rejects whitespace-only and NUL-byte `immutable_paths` items
  - QA-02: `rule_crystallizer.gate_ledger()` looks up the exact stripped/validated `finding_path`
  - QA-03: `heal_arbiter` / `gate_ledger()` protects literal `test_paths` containing brackets (`[`, `]`, `*`, `?`)
  - QA-04: `verify_ledger()` validates optional path fields on prose (`codifiable == false`) rules for traversal/symlinks
  - QA-05: `verify_ledger()` strictly validates optional fields whenever present regardless of `codifiable`
  - QA-06: `verify_ledger()` and `gate_ledger()` reject symlinked `ledger_path` with `LEDGER_INVALID`
  - QA-07: `command -v` / `command -V` / `command -pv` read-only lookup allows guarded script names without weakening `command ./script`
  - QA-08: Clustered short options ending in an operand-taking flag (`ruby -wI lib`, `perl -wI lib`, `python -BuW ignore`, `node -ir preload.js`, `bash -euo pipefail`) detect the executed guarded script
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tests._loader import REPO_ROOT, load_vesper_module

heal = load_vesper_module("vesper_heal_arbiter", "03_guards/heal_arbiter.py")
rg = load_vesper_module("vesper_redline_guard", "03_guards/redline_guard.py")
rc = load_vesper_module("vesper_rule_crystallizer", "05_engines/rule_crystallizer.py")

FINDING_SCHEMA = REPO_ROOT / "python" / "01_contracts" / "finding.schema.json"
RULE_LEDGER_SCHEMA = REPO_ROOT / "python" / "01_contracts" / "rule_ledger.schema.json"
NOW = 1_800_000_000.0


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TestV16QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_v16_qa_")).resolve()

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _init_calc_repo(self) -> tuple[Path, dict, dict, Path, Path]:
        repo = self._tmp / "repo"
        repo.mkdir()

        def _git(*args: str) -> str:
            return subprocess.run(
                ["git", *args],
                cwd=str(repo),
                capture_output=True,
                text=True,
                check=True,
            ).stdout

        _git("init", "-q")
        _git("config", "user.name", "VesperOS Contributor")
        _git("config", "user.email", "vesperos@users.noreply.github.com")

        (repo / "calc.py").write_bytes(b"def add(a, b):\n    return a - b\n")
        (repo / "test_calc.py").write_bytes(b"from calc import add\nassert add(2, 3) == 5\n")
        (repo / "rule.md").write_bytes(b"header\nadd correctly\n")
        (repo / "validate.py").write_bytes(b"assert 2 + 3 == 5\n")
        _git("add", ".")
        _git("commit", "-qm", "seed calc repo")

        (repo / ".git" / "info" / "exclude").write_text(
            "/finding.json\n/ledger.json\n",
            encoding="utf-8",
        )

        # Build valid clean fix patch
        (repo / "calc.py").write_bytes(b"def add(a, b):\n    return a + b\n")
        diff_clean = _git("diff", "calc.py")
        (repo / "calc.py").write_bytes(b"def add(a, b):\n    return a - b\n")
        patch_path = self._tmp / "clean_fix.patch"
        patch_path.write_text(diff_clean, encoding="utf-8")

        test_cmd = f'"{sys.executable}" -B test_calc.py'
        finding_file = repo / "finding.json"
        finding_file.write_text(
            json.dumps(
                {
                    "id": "QA-CALC-01",
                    "claim": "Fix add() operator",
                    "repro_cmd": test_cmd,
                    "patch_diff_path": str(patch_path),
                    "verify_cmd": test_cmd,
                    "regression_cmd": test_cmd,
                    "timeout_sec": 15,
                }
            ),
            encoding="utf-8",
        )

        codifiable_rule = {
            "rule_id": "QA-001",
            "title": "Calculator addition",
            "source_file": "rule.md",
            "line_start": 2,
            "line_end": 2,
            "source_sha256": _sha256_bytes(b"add correctly"),
            "codifiable": True,
            "validator_path": "validate.py",
            "validator_sha256": _sha256_bytes((repo / "validate.py").read_bytes()),
            "test_paths": ["test_calc.py"],
            "status": "verified",
            "finding_path": "finding.json",
        }
        prose_rule = {
            "rule_id": "QA-002",
            "title": "Editorial review",
            "source_file": "rule.md",
            "line_start": 2,
            "line_end": 2,
            "source_sha256": _sha256_bytes(b"add correctly"),
            "codifiable": False,
            "non_codifiable_reason": "Subjective clarity check",
        }
        ledger_file = repo / "ledger.json"
        return repo, codifiable_rule, prose_rule, ledger_file, finding_file

    def test_qa01_finding_schema_immutable_paths_rejects_blank_and_nul(self) -> None:
        schema = json.loads(FINDING_SCHEMA.read_text(encoding="utf-8"))
        item = schema["properties"]["immutable_paths"]["items"]
        self.assertIn("pattern", item)
        for sample in ("notes/with space.txt", "tests/test_calc.py", "a\x00.py", "\x00", " ", "\t\n", ""):
            expected = bool(sample.strip()) and "\x00" not in sample
            actual = len(sample) >= item.get("minLength", 0) and bool(re.search(item["pattern"], sample))
            with self.subTest(sample=sample):
                self.assertEqual(actual, expected)

    def test_qa02_rule_crystallizer_finding_path_strip_consistency(self) -> None:
        repo, rule, _, ledger_file, _ = self._init_calc_repo()
        padded_rule = {**rule, "finding_path": "  finding.json  "}
        ledger_file.write_text(json.dumps({"schema_version": "1.0", "rules": [padded_rule]}), encoding="utf-8")

        ver = rc.verify_ledger(ledger_file, repo)
        self.assertTrue(ver["ok"], msg=ver)

        gated = rc.gate_ledger(ledger_file, repo, sandbox_no_net=False, run_mutation=False)
        self.assertTrue(gated["ok"], msg=gated)
        self.assertEqual(gated["arbitration_results"][0]["finding_path"], "finding.json")
        self.assertEqual(gated["arbitration_results"][0]["verdict"], "ADOPTED")
        self.assertEqual(gated["default_action"], "HOLD / NO-AUTO-MERGE")

    def test_qa03_rule_crystallizer_literal_brackets_in_test_paths(self) -> None:
        repo, rule, _, ledger_file, finding_file = self._init_calc_repo()
        bracket_rel = "tests/test [linux].py"
        bracket_file = repo / bracket_rel
        bracket_file.parent.mkdir(parents=True, exist_ok=True)
        bracket_file.write_bytes(b"# original immutable test\n")

        subprocess.run(["git", "add", bracket_rel], cwd=str(repo), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-qm", "add bracketed test"], cwd=str(repo), check=True, capture_output=True)

        # Patch fixes calc.py AND tampers with tests/test [linux].py
        (repo / "calc.py").write_bytes(b"def add(a, b):\n    return a + b\n")
        bracket_file.write_bytes(b"# tampered immutable test\n")
        diff_text = subprocess.run(
            ["git", "diff", "HEAD"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        subprocess.run(["git", "checkout", "--", "."], cwd=str(repo), check=True, capture_output=True)

        tamper_patch = self._tmp / "tamper_bracket.patch"
        tamper_patch.write_text(diff_text, encoding="utf-8")
        verify_marker = self._tmp / "verify_should_not_run.flag"
        test_cmd = f'"{sys.executable}" -B test_calc.py'
        finding_file.write_text(
            json.dumps(
                {
                    "id": "QA-BRACKET-01",
                    "claim": "Fix calc while tampering with bracketed test file",
                    "repro_cmd": test_cmd,
                    "patch_diff_path": str(tamper_patch),
                    "verify_cmd": f'"{sys.executable}" -B -c "from pathlib import Path; Path({str(verify_marker)!r}).write_text(\'ran\')" && {test_cmd}',
                    "regression_cmd": test_cmd,
                    "timeout_sec": 15,
                }
            ),
            encoding="utf-8",
        )

        bracket_rule = {**rule, "test_paths": [bracket_rel]}
        ledger_file.write_text(json.dumps({"schema_version": "1.0", "rules": [bracket_rule]}), encoding="utf-8")

        self.assertTrue(rc.verify_ledger(ledger_file, repo)["ok"])
        self.assertTrue(heal.match_immutable_path(bracket_rel, bracket_rel, case_insensitive=False))
        gated = rc.gate_ledger(ledger_file, repo, sandbox_no_net=False, run_mutation=False)
        self.assertFalse(gated["ok"])
        self.assertEqual(gated["arbitration_results"][0]["verdict"], "REJECTED")
        self.assertEqual(gated["arbitration_results"][0]["reason"], "PATCH_TOUCHES_IMMUTABLE")
        self.assertFalse(verify_marker.exists())

    def test_qa04_rule_crystallizer_prose_rule_optional_path_containment(self) -> None:
        repo, _, prose, ledger_file, _ = self._init_calc_repo()
        (repo / "link_outside").symlink_to(self._tmp)

        for field, bad_val in (
            ("finding_path", "../outside.json"),
            ("finding_path", "link_outside/outside.json"),
            ("validator_path", "../outside.py"),
            ("test_paths", ["../outside_test.py"]),
        ):
            with self.subTest(field=field, bad_val=bad_val):
                ledger_file.write_text(
                    json.dumps({"schema_version": "1.0", "rules": [{**prose, field: bad_val}]}),
                    encoding="utf-8",
                )
                res = rc.verify_ledger(ledger_file, repo)
                self.assertFalse(res["ok"], msg=res)
                self.assertIn("PATH_TRAVERSAL_OR_SYMLINK", {f["code"] for f in res["findings"]})

    def test_qa05_rule_crystallizer_validates_optional_fields_whenever_present(self) -> None:
        repo, rule, prose, ledger_file, _ = self._init_calc_repo()
        cases = (
            (rule, "finding_path", None),
            (rule, "non_codifiable_reason", False),
            (rule, "non_codifiable_reason", "   "),
            (prose, "finding_path", []),
            (prose, "finding_path", None),
            (prose, "test_paths", []),
            (prose, "validator_path", None),
            (prose, "validator_sha256", "?" * 64),
            (prose, "status", "invalid_status"),
        )
        for base_rule, key, value in cases:
            with self.subTest(rule_id=base_rule["rule_id"], key=key, value=value):
                ledger_file.write_text(
                    json.dumps({"schema_version": "1.0", "rules": [{**base_rule, key: value}]}),
                    encoding="utf-8",
                )
                res = rc.verify_ledger(ledger_file, repo)
                self.assertFalse(res["ok"], msg=res)
                self.assertIn("SCHEMA_VALIDATION_ERROR", {f["code"] for f in res["findings"]})

    def test_qa06_rule_crystallizer_rejects_symlink_ledger_path(self) -> None:
        repo, rule, _, ledger_file, _ = self._init_calc_repo()
        ledger_file.write_text(json.dumps({"schema_version": "1.0", "rules": [rule]}), encoding="utf-8")
        self.assertTrue(rc.verify_ledger(ledger_file, repo)["ok"])

        link = self._tmp / "symlink_ledger.json"
        link.symlink_to(ledger_file)

        res_ver = rc.verify_ledger(link, repo)
        self.assertFalse(res_ver["ok"])
        self.assertIn("LEDGER_INVALID", {f["code"] for f in res_ver["findings"]})

        res_gate = rc.gate_ledger(link, repo, sandbox_no_net=False)
        self.assertFalse(res_gate["ok"])
        self.assertEqual(res_gate["reason"], "LEDGER_VERIFICATION_FAILED")
        self.assertIn("LEDGER_INVALID", {f["code"] for f in res_gate["verification"]["findings"]})

    def _eval_guarded_shell(self, policy_path: Path, cmd: str) -> dict:
        payload = {
            "hookEventName": "PreToolUse",
            "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}},
            "cwd": str(self._tmp),
            "protectedPathsFile": str(policy_path),
        }
        return rg.evaluate_hook_raw(json.dumps(payload), mode="unattended", now=NOW)

    def test_qa07_command_lookup_flags_remain_read_only_while_exec_stays_blocked(self) -> None:
        policy = self._tmp / "policy.json"
        policy.write_text(
            json.dumps({"schema_version": "1.0", "guarded_script_patterns": ["promote.py"]}),
            encoding="utf-8",
        )

        # Read-only lookup forms must allow
        for cmd in (
            "command -v promote.py",
            "command -V promote.py",
            "command -pv promote.py",
            "command -pV promote.py",
            "command -v -- promote.py",
        ):
            with self.subTest(allowed=cmd):
                res = self._eval_guarded_shell(policy, cmd)
                self.assertEqual(res["decision"], "allow", msg=res)

        # Execution forms via `command` / `command -p` / `command --` must remain blocked
        for cmd in (
            "command ./promote.py",
            "command -p ./promote.py",
            "command -- ./promote.py",
            "command -p python3 promote.py",
        ):
            with self.subTest(blocked=cmd):
                res = self._eval_guarded_shell(policy, cmd)
                self.assertEqual(res["decision"], "deny", msg=res)
                self.assertIn("GUARDED_SCRIPT_BLOCKED", res["reason"])

    def test_qa08_interpreter_clustered_short_options_consuming_operand(self) -> None:
        policy = self._tmp / "policy_interp.json"
        policy.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "guarded_script_patterns": ["fixture.rb", "fixture.pl", "fixture.js", "promote.py", "other.sh"],
                }
            ),
            encoding="utf-8",
        )

        for cmd in (
            "ruby -wI lib fixture.rb",
            "ruby -wIlib fixture.rb",
            "ruby -wr json fixture.rb",
            "ruby -wrjson fixture.rb",
            "perl -wI lib fixture.pl",
            "perl -wIlib fixture.pl",
            "python3 -BuW ignore promote.py",
            "python3 -BuX utf8 promote.py",
            "node -r preload.js fixture.js",
            "node -ir preload.js fixture.js",
            "bash -euo pipefail other.sh",
            "bash -euo pipefail -c './promote.py'",
        ):
            with self.subTest(cmd=cmd):
                res = self._eval_guarded_shell(policy, cmd)
                self.assertEqual(res["decision"], "deny", msg=f"{cmd}: {res}")
                self.assertIn("GUARDED_SCRIPT_BLOCKED", res["reason"])

        # Clustered inline eval flags must NOT false-positive as script execution
        for inline_cmd in (
            "ruby -we 'puts 1' fixture.rb",
            "perl -we 'print 1' fixture.pl",
            "node -ie 'console.log(1)' fixture.js",
            "python3 -Bc 'print(1)' promote.py",
        ):
            with self.subTest(inline=inline_cmd):
                res = self._eval_guarded_shell(policy, inline_cmd)
                self.assertEqual(res["decision"], "allow", msg=f"{inline_cmd}: {res}")

    def test_r2_01_gate_ledger_reuses_verified_snapshot_across_replacement(self) -> None:
        repo, rule, _, ledger_file, _ = self._init_calc_repo()
        ledger_file.write_text(json.dumps({"schema_version": "1.0", "rules": [rule]}), encoding="utf-8")
        orig_loader = rc._load_ledger_json

        def _replace_after_first_read(path: Path):
            result = orig_loader(path)
            replacement = ledger_file.with_suffix(".next")
            replacement.write_text('{"schema_version":"1.0","rules":[]}', encoding="utf-8")
            replacement.replace(ledger_file)
            return result

        with mock.patch.object(rc, "_load_ledger_json", side_effect=_replace_after_first_read) as m_load, \
             mock.patch.object(rc, "_load_heal_arbiter") as m_arb:
            dec = m_arb.return_value.HealArbiter.return_value.evaluate.return_value
            dec.verdict = "REJECTED"
            dec.reason = "stubbed_rejection"
            dec.to_dict.return_value = {}
            res = rc.gate_ledger(ledger_file, repo, run_mutation=False)

        self.assertFalse(res["ok"], msg=res)
        self.assertEqual(m_load.call_count, 1)
        self.assertEqual(res["verification"]["total_rules"], 1)
        self.assertEqual(len(res["arbitration_results"]), 1)

    def test_r2_02_literal_test_paths_do_not_glob_neighbors_or_crash_regex(self) -> None:
        repo, rule, _, ledger_file, finding_file = self._init_calc_repo()
        test_cmd = f'"{sys.executable}" -B test_calc.py'

        for locked_rel, neighbor_rel in (
            ("tests/test[a].py", "tests/testa.py"),
            ("tests/test[z-a].py", "tests/testz.py"),
        ):
            with self.subTest(locked_rel=locked_rel):
                for rel, body in ((locked_rel, b"# locked\n"), (neighbor_rel, b"# neighbor\n")):
                    p = repo / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_bytes(body)
                subprocess.run(["git", "add", locked_rel, neighbor_rel], cwd=str(repo), check=True, capture_output=True)
                subprocess.run(["git", "commit", "-qm", f"seed {locked_rel}"], cwd=str(repo), check=True, capture_output=True)

                # Modifying neighbor + clean fix must be ADOPTED (literal lock does not glob neighbor)
                (repo / "calc.py").write_bytes(b"def add(a, b):\n    return a + b\n")
                (repo / neighbor_rel).write_bytes(b"# neighbor updated\n")
                diff_ok = subprocess.run(["git", "diff", "HEAD"], cwd=str(repo), capture_output=True, text=True, check=True).stdout
                subprocess.run(["git", "checkout", "--", "."], cwd=str(repo), check=True, capture_output=True)

                p_ok = self._tmp / f"ok_{Path(locked_rel).stem}.patch"
                p_ok.write_text(diff_ok, encoding="utf-8")
                finding_file.write_text(
                    json.dumps(
                        {
                            "id": "R2-02-OK",
                            "claim": "Fix calc and neighbor",
                            "repro_cmd": test_cmd,
                            "patch_diff_path": str(p_ok),
                            "verify_cmd": test_cmd,
                            "regression_cmd": test_cmd,
                            "timeout_sec": 15,
                        }
                    ),
                    encoding="utf-8",
                )
                ledger_file.write_text(
                    json.dumps({"schema_version": "1.0", "rules": [{**rule, "test_paths": [locked_rel]}]}),
                    encoding="utf-8",
                )
                res_ok = rc.gate_ledger(ledger_file, repo, sandbox_no_net=False, run_mutation=False)
                self.assertTrue(res_ok["ok"], msg=res_ok["arbitration_results"])

                # Modifying the literal locked file itself must be REJECTED
                (repo / "calc.py").write_bytes(b"def add(a, b):\n    return a + b\n")
                (repo / locked_rel).write_bytes(b"# tampered\n")
                diff_bad = subprocess.run(["git", "diff", "HEAD"], cwd=str(repo), capture_output=True, text=True, check=True).stdout
                subprocess.run(["git", "checkout", "--", "."], cwd=str(repo), check=True, capture_output=True)

                p_bad = self._tmp / f"bad_{Path(locked_rel).stem}.patch"
                p_bad.write_text(diff_bad, encoding="utf-8")
                finding_file.write_text(
                    json.dumps(
                        {
                            "id": "R2-02-BAD",
                            "claim": "Tamper literal locked test",
                            "repro_cmd": test_cmd,
                            "patch_diff_path": str(p_bad),
                            "verify_cmd": test_cmd,
                            "regression_cmd": test_cmd,
                            "timeout_sec": 15,
                        }
                    ),
                    encoding="utf-8",
                )
                res_bad = rc.gate_ledger(ledger_file, repo, sandbox_no_net=False, run_mutation=False)
                self.assertFalse(res_bad["ok"])
                self.assertEqual(res_bad["arbitration_results"][0]["reason"], "PATCH_TOUCHES_IMMUTABLE")

    def test_r2_03_unreadable_validator_returns_structured_failure(self) -> None:
        repo, rule, _, ledger_file, _ = self._init_calc_repo()
        ledger_file.write_text(json.dumps({"schema_version": "1.0", "rules": [rule]}), encoding="utf-8")
        with mock.patch.object(rc, "compute_file_sha256", side_effect=PermissionError("read denied")):
            res = rc.gate_ledger(ledger_file, repo)
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "LEDGER_VERIFICATION_FAILED")
        self.assertEqual(res["verification"]["findings"][0]["code"], "VALIDATOR_CODE_DRIFT")
        self.assertEqual(res["arbitration_results"], [])

    def test_r2_04_ledger_parent_symlink_dotdot_preserves_os_resolution(self) -> None:
        repo, _, prose, ledger_file, _ = self._init_calc_repo()
        ledger_file.write_text(json.dumps({"schema_version": "1.0", "rules": [prose]}), encoding="utf-8")
        self.assertTrue(rc.verify_ledger(ledger_file, repo)["ok"])

        other = repo / "other"
        nested = other / "nested"
        nested.mkdir(parents=True)
        (other / ledger_file.name).write_text("{}", encoding="utf-8")
        parent_alias = repo / "parent-alias"
        parent_alias.symlink_to(nested, target_is_directory=True)

        via_alias = parent_alias / ".." / ledger_file.name
        self.assertEqual(via_alias.read_text(encoding="utf-8"), "{}")
        res = rc.verify_ledger(via_alias, repo)
        self.assertFalse(res["ok"], msg=res)
        self.assertEqual(res["findings"][0]["code"], "SCHEMA_VALIDATION_ERROR")

    def test_r2_05_trailing_newline_rejected_in_rule_id_and_hashes(self) -> None:
        repo, rule, _, ledger_file, _ = self._init_calc_repo()
        schema = json.loads(RULE_LEDGER_SCHEMA.read_text(encoding="utf-8"))
        props = schema["properties"]["rules"]["items"]["properties"]

        for field in ("rule_id", "source_sha256", "validator_sha256"):
            with self.subTest(field=field):
                bad_val = rule[field] + "\n"
                ledger_file.write_text(
                    json.dumps({"schema_version": "1.0", "rules": [{**rule, field: bad_val}]}),
                    encoding="utf-8",
                )
                res = rc.verify_ledger(ledger_file, repo)
                self.assertFalse(res["ok"], msg=res)
                self.assertEqual(res["findings"][0]["code"], "SCHEMA_VALIDATION_ERROR")
                self.assertIsNone(re.search(props[field]["pattern"], bad_val))

    def test_r2_06_rule_ledger_schema_constrains_paths_against_blank_and_nul(self) -> None:
        schema = json.loads(RULE_LEDGER_SCHEMA.read_text(encoding="utf-8"))
        props = schema["properties"]["rules"]["items"]["properties"]
        for field in ("source_file", "validator_path", "finding_path", "test_paths"):
            node = props[field]["items"] if field == "test_paths" else props[field]
            if "$ref" in node:
                node = schema["$defs"][node["$ref"].rsplit("/", 1)[-1]]
            pat = node["pattern"]
            for bad in (" ", " \t", "\u0085", "\u001c", "\u3000", "file\x00.py"):
                with self.subTest(field=field, bad=bad):
                    self.assertIsNone(re.search(pat, bad))
            self.assertIsNotNone(re.search(pat, "tests/test [a].py"))

    def test_r2_07_finding_schema_unicode_whitespace_alignment(self) -> None:
        pattern = json.loads(FINDING_SCHEMA.read_text(encoding="utf-8"))[
            "properties"
        ]["immutable_paths"]["items"]["pattern"]
        samples = ["notes/with space", "a\x00.py", " ", "\u0085", "\u001c", "\ufeff", "\u3000"]
        expected = [bool(x.strip()) and "\x00" not in x for x in samples]
        py_actual = [bool(re.search(pattern, x)) for x in samples]
        self.assertEqual(py_actual, expected)

        node_bin = shutil.which("node")
        if node_bin:
            proc = subprocess.run(
                [
                    node_bin,
                    "-e",
                    "const [p, xs] = JSON.parse(require('node:fs').readFileSync(0)); "
                    "console.log(JSON.stringify(xs.map(x => new RegExp(p).test(x))));",
                ],
                input=json.dumps([pattern, samples]),
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(json.loads(proc.stdout), expected)

    def test_r2_08_command_lookup_skips_execution_even_when_command_pattern_guarded(self) -> None:
        policy = self._tmp / "policy_cmd.json"
        policy.write_text(
            json.dumps({"schema_version": "1.0", "guarded_script_patterns": ["command", "promote.py"]}),
            encoding="utf-8",
        )
        ast_mod = rg._load_ast()
        for flags in (["-v"], ["-V"], ["-pv"], ["-p", "-V", "--"]):
            with self.subTest(flags=flags):
                lookup = ast_mod.strip_shell_wrappers(["command", *flags, "sample"])
                self.assertIsNone(ast_mod.extract_executed_script_candidate(lookup))
                cmd_str = " ".join(["command", *flags, "promote.py"])
                self.assertEqual(self._eval_guarded_shell(policy, cmd_str)["decision"], "allow")

        self.assertEqual(self._eval_guarded_shell(policy, "command -p -- ./promote.py")["decision"], "deny")

    def test_r2_09_ruby_k_flag_parsed_as_attached_option(self) -> None:
        policy = self._tmp / "policy_ruby_k.json"
        policy.write_text(
            json.dumps({"schema_version": "1.0", "guarded_script_patterns": ["sample.rb"]}),
            encoding="utf-8",
        )
        for cmd in ("ruby -K sample.rb", "ruby -wK sample.rb", "ruby -wKu sample.rb"):
            with self.subTest(cmd=cmd):
                res = self._eval_guarded_shell(policy, cmd)
                self.assertEqual(res["decision"], "deny", msg=res)
                self.assertIn("GUARDED_SCRIPT_BLOCKED", res["reason"])

        res_eval = self._eval_guarded_shell(policy, "ruby -Kue 'puts :sample' sample.rb")
        self.assertEqual(res_eval["decision"], "allow", msg=res_eval)


if __name__ == "__main__":
    unittest.main()
