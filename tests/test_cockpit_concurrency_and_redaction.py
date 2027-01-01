"""Permanent pure-English regression suite for all 5 VesperOS v3.0.0 M3 Opus QA fixes (D1-D5)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from typing import Dict, List, Tuple
import unittest
import uuid

REPO_ROOT = Path(__file__).resolve().parent.parent
VESPER_CLI = REPO_ROOT / "python" / "vesper.py"
PY = sys.executable


def _load_mod(alias: str, rel_path: str):
    target = (REPO_ROOT / "python" / rel_path).resolve()
    if not target.is_file():
        target = (REPO_ROOT / rel_path).resolve()
    spec = importlib.util.spec_from_file_location(alias, str(target))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


cockpit_mod = _load_mod("vesper_m3_qa_cockpit", "04_cockpit/cockpit_server.py")
pager_mod = _load_mod("vesper_m3_qa_pager", "02_kernel/output_pager.py")


def _raw_http(port: int, request_bytes: bytes, timeout: float = 5.0) -> Tuple[int, Dict[str, List[str]], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(request_bytes)
        chunks: List[bytes] = []
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
    status_code = int(lines[0].split(" ", 2)[1])
    headers: Dict[str, List[str]] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers.setdefault(k.strip().lower(), []).append(v.strip())
    return status_code, headers, body


class TestV30M3QaFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_m3_qa_fixes_")).resolve()
        self.ws = self._tmp / "workspace"
        self.state = self._tmp / "state"
        self.home = self._tmp / "home"
        self.tmpdir = self._tmp / "tmp"
        for d in (self.ws, self.state, self.home, self.tmpdir):
            d.mkdir()
        (self.ws / "AGENTS.md").write_text("# Workspace Rules\nKeep builds deterministic.\n", encoding="utf-8")

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "HOME": str(self.home),
            "TMPDIR": str(self.tmpdir),
            "XDG_STATE_HOME": str(self.home / ".local" / "state"),
        }
        return subprocess.run(
            [PY, "-B", str(VESPER_CLI), *args],
            cwd=str(self.ws),
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def test_01_thread_safe_load_mod_concurrent_snapshots(self) -> None:
        """D1: 12 concurrent initial /api/snapshot requests all return 200 with thread-safe _load_mod."""
        self.assertEqual([b for b in Path(__file__).read_bytes() if b >= 128], [])
        srv = cockpit_mod.create_cockpit_server(port=0, idle_timeout=60.0, workspace=self.ws, state_dir=self.state)
        port, token = srv.bound_port, srv.auth_token
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            (self.ws / "CLAUDE.md").write_text("# Workspace Rules\nNever delete production databases.\n", encoding="utf-8")
            for alias in (
                "vesper_ledger_spine",
                "vesper_activation_manager",
                "vesper_context_xray",
                "vesper_output_pager",
                "vesper_model_council",
                "vesper_rule_receipt",
                "vesper_rule_crystallizer",
                "vesper_rule_lexicon",
            ):
                sys.modules.pop(alias, None)

            n_workers = 12
            barrier = threading.Barrier(n_workers)
            req = (
                f"GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"X-Vesper-Token: {token}\r\n\r\n"
            ).encode("ascii")
            sockets = [socket.create_connection(("127.0.0.1", port), timeout=10.0) for _ in range(n_workers)]

            def _hit(sock: socket.socket) -> Tuple[int, str]:
                with sock:
                    sock.settimeout(10.0)
                    barrier.wait(timeout=10.0)
                    sock.sendall(req)
                    chunks: List[bytes] = []
                    while True:
                        data = sock.recv(65536)
                        if not data:
                            break
                        chunks.append(data)
                raw = b"".join(chunks)
                head, _, body = raw.partition(b"\r\n\r\n")
                code = int(head.decode("iso-8859-1", errors="replace").split("\r\n")[0].split(" ", 2)[1])
                doc = json.loads(body.decode("utf-8"))
                return code, str(doc.get("version", ""))

            with ThreadPoolExecutor(max_workers=n_workers) as pool:
                results = list(pool.map(_hit, sockets))
            self.assertEqual(results, [(200, "0.0.14")] * n_workers)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_02_corrupt_page_sha256_returns_409_and_export_skips_corrupt_page(self) -> None:
        """D2: Tampered page log triggers 409 Conflict withholding bytes and is skipped by --export-html."""
        script = "import sys\nfor i in range(120): print(f'FAILED line {i:03d}: ' + 'x' * 55)\nsys.exit(1)\n"
        res = pager_mod.exec_with_paging(
            [PY, "-B", "-c", script], state_dir=self.state, cwd=self.ws, emit_to_stdio=False
        )
        self.assertTrue(res["folded"])
        pid = str(res["page_id"])
        tamper_marker = "UNVERIFIED_TAMPERED_PAYLOAD_9999"
        log_path = self.state / "pages" / f"{pid}.log"
        log_path.write_text(f"TAMPERED: {tamper_marker}\n", encoding="utf-8")

        with self.assertRaises(cockpit_mod.PageIntegrityError):
            cockpit_mod.read_page_readonly(self.state, pid)

        srv = cockpit_mod.create_cockpit_server(port=0, idle_timeout=60.0, workspace=self.ws, state_dir=self.state)
        port, token = srv.bound_port, srv.auth_token
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            req = (
                f"GET /api/page?id={pid} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                f"X-Vesper-Token: {token}\r\n\r\n"
            ).encode("ascii")
            code, hdrs, body = _raw_http(port, req)
            self.assertEqual(code, 409)
            self.assertEqual(hdrs.get("x-frame-options", [""])[0], "DENY")
            self.assertNotIn(tamper_marker.encode("ascii"), body)
            doc = json.loads(body.decode("utf-8"))
            self.assertFalse(doc["ok"])
            self.assertIn("SHA-256", doc["error"])
        finally:
            srv.shutdown()
            srv.server_close()

        out_html = self._tmp / "export_skip_corrupt.html"
        proc = self._cli(
            "ui", "--workspace", str(self.ws), "--state-dir", str(self.state),
            "--export-html", str(out_html), "--json",
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        html_text = out_html.read_text(encoding="utf-8")
        self.assertNotIn(tamper_marker, html_text)
        snap = cockpit_mod.build_snapshot(self.ws, self.state, offline=True)
        self.assertNotIn(pid, snap["offline_pages"])

    def test_03_boundary_straddling_secret_and_pem_redacted_before_64k_truncation(self) -> None:
        """D3: Secrets and PEM blocks straddling the 64 KB preview cutoff are redacted before truncation."""
        api_secret = "sk-" + "proj-" + "boundarySecret9876543210abcdef123456"
        pem_hdr = "-----BE" + "GIN PRIV" + "ATE KEY-----"
        pem_ftr = "-----END PRIV" + "ATE KEY-----"
        pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"

        # Case A: API key starts just before the 64 KB cutoff and crosses 65536
        pad_a = "A" * (cockpit_mod.MAX_RAW_PREVIEW_BYTES - 12) + "\n"
        payload_a = (pad_a + "KEY=" + api_secret + "\n" + ("B" * 2048) + "\n").encode("utf-8")
        pages_dir = self.state / "pages"
        pages_dir.mkdir(parents=True, exist_ok=True)
        pid_a = "pg-boundary-api-0001"
        (pages_dir / f"{pid_a}.log").write_bytes(payload_a)
        (pages_dir / f"{pid_a}.json").write_text(
            json.dumps({
                "page_id": pid_a, "sha256": pager_mod._sha256_bytes(payload_a),
                "raw_bytes": len(payload_a), "raw_lines": 3, "returned_bytes": 200,
                "exit_code": 1, "cmd": ["test"], "created_us": 100, "readback_count": 0,
            }),
            encoding="utf-8",
        )
        rd_a = cockpit_mod.read_page_readonly(self.state, pid_a)
        self.assertTrue(rd_a["raw_truncated"])
        self.assertLessEqual(len(rd_a["raw_preview"].encode("utf-8")), cockpit_mod.MAX_RAW_PREVIEW_BYTES)
        self.assertNotIn("boundarySecret", rd_a["raw_preview"])
        self.assertNotIn("sk-" + "proj-", rd_a["raw_preview"])

        # Case B: Multi-line PEM private key block starts before 64 KB and ends after 64 KB
        pad_b = "C" * (cockpit_mod.MAX_RAW_PREVIEW_BYTES - 40) + "\n"
        payload_b = (pad_b + f"{pem_hdr}\n{pem_body}\n{pem_ftr}\n" + ("D" * 2048) + "\n").encode("utf-8")
        pid_b = "pg-boundary-pem-0002"
        (pages_dir / f"{pid_b}.log").write_bytes(payload_b)
        (pages_dir / f"{pid_b}.json").write_text(
            json.dumps({
                "page_id": pid_b, "sha256": pager_mod._sha256_bytes(payload_b),
                "raw_bytes": len(payload_b), "raw_lines": 5, "returned_bytes": 200,
                "exit_code": 1, "cmd": ["test"], "created_us": 200, "readback_count": 0,
            }),
            encoding="utf-8",
        )
        rd_b = cockpit_mod.read_page_readonly(self.state, pid_b)
        self.assertTrue(rd_b["raw_truncated"])
        self.assertLessEqual(len(rd_b["raw_preview"].encode("utf-8")), cockpit_mod.MAX_RAW_PREVIEW_BYTES)
        self.assertNotIn(pem_hdr, rd_b["raw_preview"])
        self.assertNotIn(pem_body, rd_b["raw_preview"])
        self.assertIn("[REDACTED]", rd_b["raw_preview"])

    def test_04_malformed_typed_json_fields_and_symlink_ledger_degrade_gracefully(self) -> None:
        """D4: Wrong-typed JSON fields, overflow timestamps, and symlinked ledger degrade without crashing."""
        # Symlinked ledger.jsonl
        real_ledger = self._tmp / "other_ledger.jsonl"
        real_ledger.write_text('{"kind":"guard_block"}\n', encoding="utf-8")
        os.symlink(real_ledger, self.state / "ledger.jsonl")

        # Page with wrong-typed numeric fields
        pages_dir = self.state / "pages"
        pages_dir.mkdir(parents=True, exist_ok=True)
        pid = "pg-malformed-0001"
        raw_log = b"sample log line\n"
        (pages_dir / f"{pid}.log").write_bytes(raw_log)
        (pages_dir / f"{pid}.json").write_text(
            json.dumps({
                "page_id": pid, "sha256": pager_mod._sha256_bytes(raw_log),
                "exit_code": None, "raw_bytes": "bad_int", "raw_lines": None,
                "returned_bytes": "oops", "created_us": None, "readback_count": "nan",
                "cmd": ["pytest"],
            }),
            encoding="utf-8",
        )

        # Undo journal with OverflowError timestamp (1e300)
        uj_dir = self.state / "undo_journal"
        uj_dir.mkdir(parents=True, exist_ok=True)
        (uj_dir / "manifest.json").write_text(
            json.dumps({"entries": [{"action_id": "act-1", "created_at": 1e300, "expires_at": 1e300, "target_path": "a.txt"}]}),
            encoding="utf-8",
        )

        # Slim journal with null saved_bytes
        sj_dir = self.state / "slim_journal"
        sj_dir.mkdir(parents=True, exist_ok=True)
        (sj_dir / "tx-bad.json").write_text(
            json.dumps({"tx_id": "tx-bad", "status": "applied", "saved_bytes": None, "created_at": None}),
            encoding="utf-8",
        )

        # Evolve artifacts with wrong types (nulls, string ints, non-list reviewer_vendors)
        ev_dir = self.state / "evolve"
        ev_dir.mkdir(parents=True, exist_ok=True)
        (ev_dir / "ruminate_latest.json").write_text(
            json.dumps({"sessions_scanned": None, "candidate_count": "bad", "created_at": None}), encoding="utf-8"
        )
        (ev_dir / "ablate_latest.json").write_text(
            json.dumps({"verdict": "KEEP", "total_tasks": None, "with_rule_wins": "x", "position_biased": None}), encoding="utf-8"
        )
        (ev_dir / "principles_latest.json").write_text(
            json.dumps({"ok": True, "principle_count": None, "goal_count": "y", "violation_count": None}), encoding="utf-8"
        )
        (ev_dir / "review_latest.json").write_text(
            json.dumps({"verdict": "PASS", "verification_tier": "heterogeneous_verified", "heterogeneous_verified": True, "reviewer_vendors": "not-a-list"}),
            encoding="utf-8",
        )

        snap = cockpit_mod.build_snapshot(self.ws, self.state, offline=True)
        self.assertEqual(snap["guardrails"]["guard_block_count"], 0)
        self.assertEqual(snap["pager"]["pages"][0]["exit_code"], 0)
        self.assertEqual(snap["evolve"]["latest_review"]["reviewer_vendors"], [])
        self.assertEqual(snap["journals"]["slim_entries"][0]["saved_bytes"], 0)

        # Live /api/snapshot returns 200 and --export-html succeeds
        srv = cockpit_mod.create_cockpit_server(port=0, idle_timeout=60.0, workspace=self.ws, state_dir=self.state)
        port, token = srv.bound_port, srv.auth_token
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            code, _hdrs, body = _raw_http(
                port,
                f"GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Vesper-Token: {token}\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body.decode("utf-8"))["version"], "0.0.14")
        finally:
            srv.shutdown()
            srv.server_close()

        out_html = self._tmp / "degraded_export.html"
        proc = self._cli(
            "ui", "--workspace", str(self.ws), "--state-dir", str(self.state),
            "--export-html", str(out_html), "--json",
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertEqual(stat.S_IMODE(os.lstat(out_html).st_mode), 0o600)

    def test_05_export_html_allows_symlink_parent_dir_but_refuses_symlink_target(self) -> None:
        """D5: --export-html succeeds under symlinked parent (e.g. macOS /tmp) while refusing symlink target."""
        # 1. Explicit symlinked parent directory inside temp dir
        real_parent = self._tmp / "real_out_dir"
        real_parent.mkdir()
        link_parent = self._tmp / "link_out_dir"
        os.symlink(real_parent, link_parent)
        via_link_out = link_parent / "cockpit_via_link_parent.html"
        proc = self._cli(
            "ui", "--workspace", str(self.ws), "--state-dir", str(self.state),
            "--export-html", str(via_link_out), "--json",
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertTrue((real_parent / "cockpit_via_link_parent.html").is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(real_parent / "cockpit_via_link_parent.html").st_mode), 0o600)

        # 2. Real /tmp/<unique>.html path (on macOS /tmp -> /private/tmp symlink)
        tmp_out = Path("/tmp") / f"vesper_m3_qa_d5_{uuid.uuid4().hex[:12]}.html"
        try:
            proc_tmp = self._cli(
                "ui", "--workspace", str(self.ws), "--state-dir", str(self.state),
                "--export-html", str(tmp_out), "--json",
            )
            self.assertEqual(proc_tmp.returncode, 0, msg=proc_tmp.stdout + proc_tmp.stderr)
            self.assertTrue(tmp_out.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(tmp_out).st_mode), 0o600)
        finally:
            tmp_out.unlink(missing_ok=True)

        # 3. Symlinked final target file MUST still be refused (exit 2)
        victim = real_parent / "victim.html"
        victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
        target_symlink = link_parent / "symlink_leaf.html"
        os.symlink(victim, target_symlink)
        proc_bad = self._cli(
            "ui", "--workspace", str(self.ws), "--state-dir", str(self.state),
            "--export-html", str(target_symlink), "--json",
        )
        self.assertEqual(proc_bad.returncode, 2, msg=proc_bad.stdout + proc_bad.stderr)
        self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_OVERWRITE")


if __name__ == "__main__":
    unittest.main()
