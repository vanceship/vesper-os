"""Comprehensive unit and CLI tests for `02_kernel/constitution_compiler.py`."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Sequence

from tests._loader import REPO_ROOT, load_vesper_module

cc_mod = load_vesper_module("vesper_constitution_compiler", "02_kernel/constitution_compiler.py")
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"


def _run_vesper(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(VESPER_CLI), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30.0,
        check=False,
    )


class TestConstitutionCompiler(unittest.TestCase):
    def test_schema_file_exists_and_valid_json(self) -> None:
        schema_path = REPO_ROOT / "python" / "01_contracts" / "constitution.schema.json"
        self.assertTrue(schema_path.is_file())
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(doc["$id"], "https://vesper-os.local/schemas/constitution.schema.json")
        self.assertIn("ConstitutionSource", doc["$defs"])
        self.assertIn("ConstitutionManifest", doc["$defs"])

    def test_deterministic_compile_all_formats_and_identical_manifest(self) -> None:
        sample = cc_mod.default_sample_constitution()
        sample["clients"].append(
            {
                "client_id": "text-agent",
                "output_path": "shells/plain_rules.txt",
                "format": "text",
                "title": "Plain Text Thin Shell",
                "pointer_refs": ["00_constitution/redlines.json"],
            }
        )
        sample["identities"].append(
            {
                "role_id": "builder",
                "display_name": "Builder",
                "output_path": "identities/builder.json",
                "format": "json",
                "mission": "Implement deterministic pure-stdlib kernel modules.",
                "scope": ["Kernel code"],
                "hard_limits": ["Zero private strings"],
            }
        )
        sample["identities"].append(
            {
                "role_id": "auditor",
                "display_name": "Auditor",
                "output_path": "identities/auditor.txt",
                "format": "text",
                "mission": "Audit manifests for 1-byte drift.",
                "scope": ["Read-only verification"],
                "hard_limits": ["No writes"],
            }
        )

        with tempfile.TemporaryDirectory(prefix="vesper_cc_det_") as tmp:
            root = Path(tmp).resolve()
            out_a = root / "out_a"
            out_b = root / "out_b"

            rep_a = cc_mod.compile_constitution(sample, out_dir=out_a, dry_run=False)
            rep_b = cc_mod.compile_constitution(sample, out_dir=out_b, dry_run=False)

            self.assertTrue(rep_a.ok and rep_b.ok)
            self.assertEqual(rep_a.manifest, rep_b.manifest)
            self.assertEqual(
                (out_a / "manifest.json").read_bytes(),
                (out_b / "manifest.json").read_bytes(),
            )
            for entry in rep_a.manifest["files"]:
                rel = entry["rel_path"]
                self.assertEqual((out_a / rel).read_bytes(), (out_b / rel).read_bytes())

            vrep = cc_mod.verify_compiled_dir(out_a, source=sample)
            self.assertTrue(vrep.ok)
            self.assertEqual(vrep.drift_count, 0)
            self.assertEqual(vrep.checked_files, 7)

    def test_dry_run_does_not_write_and_missing_out_fails_closed(self) -> None:
        sample = cc_mod.default_sample_constitution()
        with tempfile.TemporaryDirectory(prefix="vesper_cc_dry_") as tmp:
            nonexistent = Path(tmp).resolve() / "never_created"
            rep = cc_mod.compile_constitution(sample, out_dir=nonexistent, dry_run=True)
            self.assertTrue(rep.ok)
            self.assertTrue(rep.dry_run)
            self.assertFalse(nonexistent.exists())

        with self.assertRaises(cc_mod.ConstitutionError):
            cc_mod.compile_constitution(sample, out_dir=None, dry_run=False)
        self.assertTrue(cc_mod._is_forbidden_host_root(Path("/")))
        self.assertTrue(cc_mod._is_forbidden_host_root(Path.home()))

    def test_byte_budget_exceeded_fails_closed_with_zero_writes(self) -> None:
        sample = cc_mod.default_sample_constitution()
        sample["clients"][0]["max_bytes"] = 64  # Way below rendered size (~500 B)

        with tempfile.TemporaryDirectory(prefix="vesper_cc_budget_") as tmp:
            out_dir = Path(tmp).resolve() / "sandbox"
            with self.assertRaises(cc_mod.ByteBudgetExceededError) as ctx:
                cc_mod.compile_constitution(sample, out_dir=out_dir, dry_run=False)
            self.assertEqual(ctx.exception.rel_path, "shells/CLI_RULES.md")
            self.assertGreater(ctx.exception.actual_bytes, 64)
            # Fail-closed before writing any partial artifacts
            self.assertFalse(out_dir.exists())

        # Also test identity card byte budget
        sample_id = cc_mod.default_sample_constitution()
        sample_id["identities"][0]["max_bytes"] = 64
        with self.assertRaises(cc_mod.ByteBudgetExceededError) as ctx2:
            cc_mod.compile_constitution(sample_id, dry_run=True)
        self.assertEqual(ctx2.exception.rel_path, "identities/coordinator.md")

    def test_schema_and_path_traversal_negative_cases(self) -> None:
        base = cc_mod.default_sample_constitution()

        # 1. Parent traversal `..`
        bad_trav = copy.deepcopy(base)
        bad_trav["clients"][0]["output_path"] = "../escape.md"
        with self.assertRaises(cc_mod.PathTraversalError):
            cc_mod.validate_constitution_data(bad_trav)

        # 2. Absolute path
        bad_abs = copy.deepcopy(base)
        bad_abs["clients"][0]["output_path"] = "/tmp/evil.md"
        with self.assertRaises(cc_mod.PathTraversalError):
            cc_mod.validate_constitution_data(bad_abs)

        # 3. Duplicate output_path collision across client and identity
        bad_dup = copy.deepcopy(base)
        bad_dup["identities"][0]["output_path"] = bad_dup["clients"][0]["output_path"]
        with self.assertRaises(cc_mod.SchemaValidationError):
            cc_mod.validate_constitution_data(bad_dup)

        # 4. Reserved manifest.json collision
        bad_man = copy.deepcopy(base)
        bad_man["clients"][0]["output_path"] = "manifest.json"
        with self.assertRaises(cc_mod.SchemaValidationError):
            cc_mod.validate_constitution_data(bad_man)

        # 5. Bool masquerading as integer max_shell_bytes
        bad_bool = copy.deepcopy(base)
        bad_bool["defaults"]["max_shell_bytes"] = True
        with self.assertRaises(cc_mod.SchemaValidationError):
            cc_mod.validate_constitution_data(bad_bool)

        # 6. Unknown top-level key
        bad_extra = copy.deepcopy(base)
        bad_extra["rogue_field"] = 123
        with self.assertRaises(cc_mod.SchemaValidationError):
            cc_mod.validate_constitution_data(bad_extra)

    def test_verify_detects_1byte_edit_missing_extra_symlink_and_source_mismatch(self) -> None:
        sample = cc_mod.default_sample_constitution()
        with tempfile.TemporaryDirectory(prefix="vesper_cc_drift_") as tmp:
            out_dir = Path(tmp).resolve() / "compiled"
            cc_mod.compile_constitution(sample, out_dir=out_dir, dry_run=False)
            self.assertTrue(cc_mod.verify_compiled_dir(out_dir, source=sample).ok)

            # A. 1-byte same-length edit on managed file
            shell_path = out_dir / "shells/CLI_RULES.md"
            orig_bytes = shell_path.read_bytes()
            mutated = bytearray(orig_bytes)
            mutated[-2] = ord("X") if mutated[-2] != ord("X") else ord("Y")
            self.assertEqual(len(mutated), len(orig_bytes))
            shell_path.write_bytes(bytes(mutated))

            v_mod = cc_mod.verify_compiled_dir(out_dir)
            self.assertFalse(v_mod.ok)
            self.assertTrue(any(d.code == "MODIFIED" and d.rel_path == "shells/CLI_RULES.md" for d in v_mod.drifts))
            # Restore original
            shell_path.write_bytes(orig_bytes)

            # B. Missing managed file
            id_path = out_dir / "identities/reviewer.md"
            id_backup = id_path.read_bytes()
            id_path.unlink()
            v_miss = cc_mod.verify_compiled_dir(out_dir)
            self.assertFalse(v_miss.ok)
            self.assertTrue(any(d.code == "MISSING" and d.rel_path == "identities/reviewer.md" for d in v_miss.drifts))
            id_path.write_bytes(id_backup)

            # C. Unmanaged extra file
            extra = out_dir / "shells/rogue_note.md"
            extra.write_text("unmanaged\n", encoding="utf-8")
            v_extra = cc_mod.verify_compiled_dir(out_dir)
            self.assertFalse(v_extra.ok)
            self.assertTrue(any(d.code == "UNMANAGED_EXTRA" and d.rel_path == "shells/rogue_note.md" for d in v_extra.drifts))
            extra.unlink()

            # D. Unmanaged symlink
            sym = out_dir / "shells/link.md"
            sym.symlink_to(shell_path)
            v_sym = cc_mod.verify_compiled_dir(out_dir)
            self.assertFalse(v_sym.ok)
            self.assertTrue(any(d.code == "SYMLINK_FORBIDDEN" for d in v_sym.drifts))
            sym.unlink()

            # E. Source constitution updated without recompiling
            updated_source = copy.deepcopy(sample)
            updated_source["version"] = "1.2.1"
            v_stale = cc_mod.verify_compiled_dir(out_dir, source=updated_source)
            self.assertFalse(v_stale.ok)
            self.assertTrue(any(d.code == "SOURCE_MISMATCH" for d in v_stale.drifts))

    def test_vesper_cli_compile_rules_and_verify_nonzero_on_drift(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vesper_cc_cli_") as tmp:
            root = Path(tmp).resolve()
            out_dir = root / "out"

            p_dry = _run_vesper(["compile-rules", "--sample", "--dry-run", "--json"])
            self.assertEqual(p_dry.returncode, 0, msg=p_dry.stderr or p_dry.stdout)
            self.assertTrue(json.loads(p_dry.stdout)["dry_run"])

            p_comp = _run_vesper(["compile-rules", "--sample", "--out", str(out_dir), "--json"])
            self.assertEqual(p_comp.returncode, 0, msg=p_comp.stderr or p_comp.stdout)
            self.assertTrue((out_dir / "manifest.json").is_file())

            p_ver_ok = _run_vesper(["compile-rules", "--verify", str(out_dir), "--sample", "--json"])
            self.assertEqual(p_ver_ok.returncode, 0, msg=p_ver_ok.stderr or p_ver_ok.stdout)
            self.assertTrue(json.loads(p_ver_ok.stdout)["ok"])

            # Mutate 1 byte -> verify must return non-zero
            target = out_dir / "identities/coordinator.md"
            raw = bytearray(target.read_bytes())
            raw[10] ^= 0x01
            target.write_bytes(bytes(raw))

            p_ver_fail = _run_vesper(["compile-rules", "--verify", str(out_dir), "--json"])
            self.assertNotEqual(p_ver_fail.returncode, 0)
            fail_json = json.loads(p_ver_fail.stdout)
            self.assertFalse(fail_json["ok"])
            self.assertGreaterEqual(fail_json["drift_count"], 1)


if __name__ == "__main__":
    unittest.main()
