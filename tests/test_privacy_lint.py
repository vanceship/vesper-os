"""Unit tests for `scripts/privacy_lint.py` (Day-0 Zero-Privacy Lint Guard)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests._loader import REPO_ROOT, load_vesper_module

privacy_lint = load_vesper_module("vesper_privacy_lint", "scripts/privacy_lint.py")


class PrivacyLintTest(unittest.TestCase):
    """Verify repository cleanliness and deterministic detection of synthetic leaks."""

    def test_repository_self_scan_zero_violations_and_pure_ascii(self) -> None:
        for rel in ("scripts/privacy_lint.py", "tests/test_privacy_lint.py"):
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")
        report = privacy_lint.scan_repository(REPO_ROOT)
        self.assertGreater(report.scanned_files, 5)
        self.assertTrue(
            report.ok,
            msg=f"Expected 0 privacy violations in repo, got: {[v.format_line() for v in report.violations]}",
        )

    def test_detects_personal_host_and_volume_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            mac_home = "/" + "Users" + "/" + "alex_synthetic" + "/workspace/app.py"
            ext_vol = "/" + "Volumes" + "/" + "VaultDrive01" + "/backups/dump.sql"
            linux_home = "/" + "home" + "/" + "dev_operator" + "/.config/token"
            win_home = "C:" + "\\" + "Users" + "\\" + "corp_member" + "\\" + "Documents"
            clean_abstract = "/path/to/workspace/vesper-os and /" + "Users" + "/placeholder/demo"

            sample = tmp_dir / "paths_fixture.txt"
            sample.write_text(
                "\n".join([mac_home, ext_vol, linux_home, win_home, clean_abstract]) + "\n",
                encoding="utf-8",
            )

            report = privacy_lint.scan_repository(tmp_dir)
            self.assertFalse(report.ok)
            rules_by_line = {(v.line, v.rule_id) for v in report.violations}
            self.assertIn((1, "PRIV_MAC_USER_PATH"), rules_by_line)
            self.assertIn((2, "PRIV_VOLUME_PATH"), rules_by_line)
            self.assertIn((3, "PRIV_LINUX_HOME_PATH"), rules_by_line)
            self.assertIn((4, "PRIV_WIN_USER_PATH"), rules_by_line)
            self.assertFalse(any(v.line == 5 for v in report.violations))

    def test_detects_secret_tokens_and_private_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pem_hdr = "-----BE" + "GIN OPENSSH PRIV" + "ATE KEY-----"
            gh_tok = "gh" + "p_" + ("A1b2C3d4E5" * 3)
            sk_tok = "sk-" + "proj-" + ("x9Y8z7W6v5" * 3)
            aws_tok = "AK" + "IA" + "1234567890ABCDEF"
            gcp_tok = "AI" + "za" + ("B" * 35)

            sample = tmp_dir / "secrets_fixture.env.txt"
            sample.write_text(
                "\n".join([pem_hdr, gh_tok, sk_tok, aws_tok, gcp_tok]) + "\n",
                encoding="utf-8",
            )

            report = privacy_lint.scan_repository(tmp_dir)
            rule_ids = {v.rule_id for v in report.violations}
            self.assertIn("PRIV_PRIVATE_KEY_HEADER", rule_ids)
            self.assertIn("PRIV_GITHUB_TOKEN", rule_ids)
            self.assertIn("PRIV_SK_API_KEY", rule_ids)
            self.assertIn("PRIV_AWS_ACCESS_KEY", rule_ids)
            self.assertIn("PRIV_GOOGLE_API_KEY", rule_ids)
            self.assertEqual(len(report.violations), 5)

    def test_external_plain_and_sha256_blocklists_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            target_dir = tmp_dir / "repo"
            target_dir.mkdir()

            synthetic_org = "Nebula" + " Retail " + "Holdings"
            synthetic_cjk_brand = "\u865a\u6784\u661f\u8fb0" + "\u5b9e\u9a8c\u5de5\u574a"
            cjk_digest = hashlib.sha256(synthetic_cjk_brand.encode("utf-8")).hexdigest()

            doc = target_dir / "notes.md"
            doc.write_text(
                f" Safe intro line\n Partner: {synthetic_org}\n \u5185\u90e8\u9879\u76ee\u4ee3\u53f7\u5305\u542b{synthetic_cjk_brand}\u6570\u636e\u53e3\u5f84\u3002\n",
                encoding="utf-8",
            )

            plain_file = tmp_dir / "plain_words.txt"
            plain_file.write_text(f"# comment\n{synthetic_org}\n", encoding="utf-8")

            sha_file = tmp_dir / "sha_words.json"
            sha_file.write_text(json.dumps({"hashes": [cjk_digest]}), encoding="utf-8")

            script = REPO_ROOT / "scripts" / "privacy_lint.py"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(script),
                    "--root",
                    str(target_dir),
                    "--blocklist-file",
                    str(plain_file),
                    "--blocklist-sha256",
                    str(sha_file),
                    "--json",
                ],
                capture_output=True,
                text=True,
                env={"PYTHONDONTWRITEBYTECODE": "1"},
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["violation_count"], 2)
            found_rules = {(item["line"], item["rule_id"]) for item in payload["violations"]}
            self.assertIn((2, "PRIV_BLOCKLIST_PLAIN"), found_rules)
            self.assertIn((3, "PRIV_BLOCKLIST_SHA256"), found_rules)

            long_inline = json.dumps(
                {"hashes": [cjk_digest] + [hashlib.sha256(f"pad_{i}".encode()).hexdigest() for i in range(6)]}
            )
            self.assertGreater(len(long_inline), 300)
            loaded = privacy_lint.load_sha256_blocklist(long_inline)
            self.assertEqual(len(loaded), 7)


if __name__ == "__main__":
    unittest.main()
