"""Permanent pure-ASCII red-team regression suite for VesperOS v3.0.0 M3.

Verifies all 5 physical security locks of `04_cockpit/cockpit_server.py` (`vesper ui`),
AST network import quarantine, LOC/ASCII budgets, zero-write HTTP reads, XSS/secret
immunity on `--export-html`, idle auto-shutdown under slow TCP sockets, and v3.0.0 parity.
"""

from __future__ import annotations

import ast
import hashlib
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
import time
from typing import Dict, List, Tuple
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON_ROOT = REPO_ROOT / "python"
VESPER_CLI = PYTHON_ROOT / "vesper.py"
PY = sys.executable

QUARANTINED_NET_MODULES = frozenset({"http", "socket", "socketserver", "urllib", "webbrowser", "ssl", "ftplib", "smtplib", "xmlrpc", "asyncio"})


def _load_mod(alias: str, rel_path: str):
    target = (PYTHON_ROOT / rel_path).resolve()
    if not target.is_file():
        target = (REPO_ROOT / rel_path).resolve()
    spec = importlib.util.spec_from_file_location(alias, str(target))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[alias] = mod
    spec.loader.exec_module(mod)
    return mod


cockpit_mod = _load_mod("vesper_m3_cockpit_test", "04_cockpit/cockpit_server.py")
pager_mod = _load_mod("vesper_m3_pager_test", "02_kernel/output_pager.py")
spine_mod = _load_mod("vesper_m3_spine_test", "02_kernel/ledger_spine.py")


def _raw_http(port: int, request_bytes: bytes, timeout: float = 3.0) -> Tuple[int, Dict[str, List[str]], bytes]:
    """Send raw HTTP/1.1 bytes over 127.0.0.1 and parse status, headers, and body."""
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


def _snapshot_tree_with_mtime(root: Path) -> Dict[str, Tuple[int, int, str]]:
    snap: Dict[str, Tuple[int, int, str]] = {}
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for fn in sorted(fns):
            p = Path(dp) / fn
            st = p.lstat()
            digest = hashlib.sha256(p.read_bytes()).hexdigest() if stat.S_ISREG(st.st_mode) else "nonreg"
            snap[p.relative_to(root).as_posix()] = (st.st_mtime_ns, st.st_size, digest)
    return snap


def _assert_security_headers(tc: unittest.TestCase, headers: Dict[str, List[str]]) -> None:
    csp = headers.get("content-security-policy", [""])[0]
    tc.assertIn("default-src 'none'", csp)
    tc.assertIn("frame-ancestors 'none'", csp)
    tc.assertIn("base-uri 'none'", csp)
    tc.assertIn("form-action 'none'", csp)
    tc.assertEqual(headers.get("x-frame-options", [""])[0], "DENY")
    tc.assertEqual(headers.get("x-content-type-options", [""])[0], "nosniff")
    tc.assertEqual(headers.get("referrer-policy", [""])[0], "no-referrer")
    tc.assertEqual(headers.get("cache-control", [""])[0], "no-store")
    tc.assertNotIn("access-control-allow-origin", headers)


class TestV30M3StaticBudgetsAndQuarantine(unittest.TestCase):
    def test_ast_network_quarantine_loc_ascii_and_version_parity(self) -> None:
        budgets = {
            "python/04_cockpit/cockpit_server.py": 620,
            "python/vesper.py": 280,
            "python/02_kernel/ledger_spine.py": 550,
            "python/02_kernel/output_pager.py": 900,
            "python/08_evolve/poteto_loop.py": 780,
            "python/08_evolve/model_council.py": 650,
        }
        for rel, cap in budgets.items():
            p = REPO_ROOT / rel
            raw = p.read_bytes()
            self.assertEqual([b for b in raw if b >= 128], [], msg=f"Non-ASCII byte in {rel}")
            self.assertLessEqual(len(raw.splitlines()), cap, msg=f"{rel} LOC {len(raw.splitlines())} > {cap}")

        # Pure ASCII test file itself
        self.assertEqual([b for b in Path(__file__).read_bytes() if b >= 128], [])

        # 07_context untouched == 1476 LOC
        ctx_loc = sum(len(p.read_bytes().splitlines()) for p in sorted((PYTHON_ROOT / "07_context").glob("*.py")))
        self.assertEqual(ctx_loc, 1476)

        # Total tracked non-test .py LOC <= 44,450 AND AST network import quarantine strictly in python/04_cockpit/
        tracked = set(subprocess.check_output(["git", "ls-files", "*.py"], cwd=str(REPO_ROOT), text=True).splitlines())
        untracked = set(subprocess.check_output(["git", "ls-files", "--others", "--exclude-standard", "*.py"], cwd=str(REPO_ROOT), text=True).splitlines())
        prod_files = sorted(
            f for f in (tracked | untracked)
            if not f.startswith(("tests/", "contrib/", "conformance/")) and (REPO_ROOT / f).is_file()
        )
        total_loc = sum(len((REPO_ROOT / f).read_bytes().splitlines()) for f in prod_files)
        self.assertLessEqual(total_loc, 44450, msg=f"Total prod LOC {total_loc} > 44450")

        for rel in prod_files:
            if rel.startswith("python/04_cockpit/"):
                continue
            tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"), filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for a in node.names:
                        self.assertNotIn(a.name.split(".")[0], QUARANTINED_NET_MODULES, msg=f"Network import {a.name} in {rel}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], QUARANTINED_NET_MODULES, msg=f"Network import {node.module} in {rel}")

        # Version 0.0.15 parity
        proc = subprocess.run([PY, "-B", str(VESPER_CLI), "--version"], capture_output=True, text=True, check=True)
        self.assertEqual(proc.stdout.strip(), "vesper 0.0.15")
        self.assertEqual(cockpit_mod.VESPER_VERSION, "0.0.15")


class TestV30M3CockpitRedTeamAndRuntime(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = Path(tempfile.mkdtemp(prefix="vesper_m3_ui_")).resolve()
        self.ws = self._tmp / "workspace"
        self.state = self._tmp / "state"
        self.ws.mkdir()
        self.state.mkdir()
        self.canary_secret_ws = "CANARY_PRIVATE_WS_MARKER_987654"
        self.fake_api_key = "sk-" + "proj-" + "1234567890abcdef1234567890abcdef"
        self.xss_payload = "</script><script>alert(1)</script>"

        (self.ws / "AGENTS.md").write_text(f"# Workspace Rules\nMarker: {self.canary_secret_ws}\n", encoding="utf-8")
        (self.ws / "PRINCIPLES.md").write_text("# Principles\n- Correctness over speed.\n", encoding="utf-8")
        (self.ws / "GOALS.md").write_text(
            "## Keep Cold Start Fast\n- Baseline: 19 ms\n- Target: 17 ms\n- Metric: p50 ms\n- Guardrail: 0 regressions\n",
            encoding="utf-8",
        )

        # Create a real folded page containing XSS payload and synthetic secret
        script = (
            "import sys\n"
            f"print('FAILED test_xss: {self.xss_payload} token={self.fake_api_key}')\n"
            "for i in range(120):\n"
            "    print(f'line {i:03d}: ' + 'a' * 60)\n"
            "sys.exit(1)\n"
        )
        res = pager_mod.exec_with_paging(
            [PY, "-B", "-c", script], state_dir=self.state, cwd=self.ws, emit_to_stdio=False
        )
        self.assertTrue(res["folded"])
        self.page_id = str(res["page_id"])

        # Seed evolve artifacts and drill event
        spine_mod.append_ledger_event(self.state, "guard_block", {"reason": "test_live"}, is_drill=False)
        spine_mod.append_ledger_event(self.state, "guard_block", {"reason": "test_drill"}, is_drill=True)
        edir = self.state / "evolve"
        edir.mkdir(parents=True, exist_ok=True)
        (edir / "ablate_latest.json").write_text(
            json.dumps({"verdict": "KEEP", "total_tasks": 3, "with_rule_wins": 3, "position_biased": 0, "created_at": "2026-12-31T00:00:00Z"}),
            encoding="utf-8",
        )
        (edir / "review_latest.json").write_text(
            json.dumps({"verdict": "PASS", "verification_tier": "heterogeneous_verified", "heterogeneous_verified": True, "reviewer_vendors": ["openai"], "created_at": "2026-12-31T00:00:00Z"}),
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def _cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(self._tmp / "home")}
        return subprocess.run(
            [PY, "-B", str(VESPER_CLI), *args], cwd=str(self.ws), capture_output=True, text=True, env=env, check=False
        )

    def test_cli_flag_validation_and_symlink_refusals(self) -> None:
        # No --host flag exposed
        h = self._cli("ui", "--help")
        self.assertEqual(h.returncode, 0)
        self.assertNotIn("--host", h.stdout)

        for bad_args in (
            ("ui", "--port", "-1", "--json"),
            ("ui", "--port", "70000", "--json"),
            ("ui", "--idle-timeout", "0", "--json"),
            ("ui", "--idle-timeout", "-5", "--json"),
            ("ui", "--idle-timeout", "nan", "--json"),
            ("ui", "--idle-timeout", "inf", "--json"),
            ("ui", "--workspace", str(self._tmp / "does_not_exist"), "--json"),
        ):
            proc = self._cli(*bad_args)
            self.assertEqual(proc.returncode, 2, msg=f"Expected exit 2 for {bad_args}, got {proc.returncode}: {proc.stdout}{proc.stderr}")

        ws_link = self._tmp / "ws_link"
        sd_link = self._tmp / "sd_link"
        out_link = self._tmp / "out_link.html"
        os.symlink(self.ws, ws_link)
        os.symlink(self.state, sd_link)
        os.symlink(self._tmp / "real_out.html", out_link)

        for sym_args in (
            ("ui", "--workspace", str(ws_link), "--export-html", str(self._tmp / "a.html"), "--json"),
            ("ui", "--workspace", str(self.ws), "--state-dir", str(sd_link), "--export-html", str(self._tmp / "b.html"), "--json"),
            ("ui", "--workspace", str(self.ws), "--state-dir", str(self.state), "--export-html", str(out_link), "--json"),
        ):
            proc = self._cli(*sym_args)
            self.assertEqual(proc.returncode, 2, msg=f"Expected exit 2 for symlink {sym_args}: {proc.stdout}{proc.stderr}")

    def test_live_server_five_security_locks_and_zero_disk_writes(self) -> None:
        srv = cockpit_mod.create_cockpit_server(port=0, idle_timeout=60.0, workspace=self.ws, state_dir=self.state)
        port = srv.bound_port
        token = srv.auth_token
        self.assertEqual(srv.server_address[0], "127.0.0.1")
        self.assertGreaterEqual(len(token), 40)
        self.assertIn(f"http://127.0.0.1:{port}/#t={token}", srv.bootstrap_url)

        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        before_state = _snapshot_tree_with_mtime(self.state)
        try:
            # Lock 2: Host header attacks -> 403
            for bad_req in (
                b"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n",
                b"GET / HTTP/1.1\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n",
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.com\r\n\r\n".encode("ascii"),
                f"GET / HTTP/1.1\r\nHost: localhost.:{port}\r\n\r\n".encode("ascii"),
                f"GET / HTTP/1.1\r\nHost: user@127.0.0.1:{port}\r\n\r\n".encode("ascii"),
            ):
                code, hdrs, _ = _raw_http(port, bad_req)
                self.assertEqual(code, 403, msg=f"Host check failed for {bad_req!r}")
                _assert_security_headers(self, hdrs)

            # Lock 3: Origin & Sec-Fetch-Site attacks -> 403
            for cross_req in (
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.com\r\n\r\n".encode("ascii"),
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\n\r\n".encode("ascii"),
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-site\r\n\r\n".encode("ascii"),
            ):
                code, hdrs, _ = _raw_http(port, cross_req)
                self.assertEqual(code, 403, msg=f"Origin/Sec-Fetch check failed for {cross_req!r}")
                _assert_security_headers(self, hdrs)

            # Lock 4: Non-GET/HEAD methods -> 405 + Allow: GET, HEAD
            for verb, path in (("POST", "/api/snapshot"), ("DELETE", "/"), ("PUT", "/"), ("PATCH", "/api/page"), ("OPTIONS", "/"), ("PROPFIND", "/")):
                req = f"{verb} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Vesper-Token: {token}\r\nContent-Length: 0\r\n\r\n".encode("ascii")
                code, hdrs, _ = _raw_http(port, req)
                self.assertEqual(code, 405, msg=f"Method {verb} {path} returned {code}")
                self.assertEqual(hdrs.get("allow", [""])[0], "GET, HEAD")
                _assert_security_headers(self, hdrs)

            # Token query param and missing/bad header attacks -> 403
            for auth_req in (
                f"GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"),
                f"GET /api/snapshot?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"),
                f"GET /api/snapshot?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Vesper-Token: {token}\r\n\r\n".encode("ascii"),
                f"GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"),
                f"GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Vesper-Token: wrongtoken\r\n\r\n".encode("ascii"),
            ):
                code, hdrs, _ = _raw_http(port, auth_req)
                self.assertEqual(code, 403, msg=f"Auth check failed for {auth_req!r}")
                _assert_security_headers(self, hdrs)

            # Unknown route -> 404 with security headers
            code, hdrs, _ = _raw_http(port, f"GET /nope HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"))
            self.assertEqual(code, 404)
            _assert_security_headers(self, hdrs)

            # Valid GET / returns static shell with ZERO private workspace data & zero innerHTML
            code, hdrs, body = _raw_http(port, f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode("ascii"))
            self.assertEqual(code, 200)
            _assert_security_headers(self, hdrs)
            shell_html = body.decode("utf-8")
            self.assertNotIn(self.canary_secret_ws, shell_html)
            self.assertNotIn(self.page_id, shell_html)
            self.assertNotIn("innerHTML", shell_html)

            # Valid HEAD / succeeds with empty body
            code, hdrs, body = _raw_http(port, f"HEAD / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n".encode("ascii"))
            self.assertEqual(code, 200)
            self.assertEqual(body, b"")
            _assert_security_headers(self, hdrs)

            # Valid /api/snapshot returns real 5-card data
            code, hdrs, body = _raw_http(
                port,
                f"GET /api/snapshot HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\nX-Vesper-Token: {token}\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(code, 200)
            _assert_security_headers(self, hdrs)
            snap = json.loads(body.decode("utf-8"))
            self.assertEqual(snap["version"], "0.0.15")
            self.assertEqual(snap["guardrails"]["guard_block_count"], 1)
            self.assertEqual(snap["guardrails"]["drill_guard_block_count"], 1)
            self.assertEqual(snap["pager"]["fold_count"], 1)
            self.assertEqual(snap["evolve"]["latest_ablate"]["verdict"], "KEEP")
            self.assertEqual(snap["evolve"]["latest_review"]["verification_tier"], "heterogeneous_verified")
            self.assertGreater(snap["xray"]["exact_startup_bytes"], 0)
            self.assertNotIn(self.fake_api_key, body.decode("utf-8"))

            # Valid /api/page returns redacted folded + raw output with SHA-256 verified
            code, hdrs, body = _raw_http(
                port,
                f"GET /api/page?id={self.page_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Vesper-Token: {token}\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(code, 200)
            _assert_security_headers(self, hdrs)
            pg = json.loads(body.decode("utf-8"))
            self.assertTrue(pg["sha256_verified"])
            self.assertEqual(pg["readback_count"], 0)
            self.assertIn("[REDACTED]", pg["raw_preview"])
            self.assertNotIn(self.fake_api_key, pg["raw_preview"])
            self.assertNotIn(self.fake_api_key, pg["folded_text"])

            # Valid /api/xray.svg returns SVG
            code, hdrs, body = _raw_http(
                port,
                f"GET /api/xray.svg HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Vesper-Token: {token}\r\n\r\n".encode("ascii"),
            )
            self.assertEqual(code, 200)
            _assert_security_headers(self, hdrs)
            self.assertIn(b"<svg ", body)

            # Lock 4 ZERO DISK WRITES check: mtimes, sizes, and SHA-256 in state_dir unchanged!
            self.assertEqual(before_state, _snapshot_tree_with_mtime(self.state))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_export_html_xss_escape_secret_redaction_and_0600_mode(self) -> None:
        out_html = self._tmp / "cockpit_export.html"
        before_state = _snapshot_tree_with_mtime(self.state)
        proc = self._cli("ui", "--workspace", str(self.ws), "--state-dir", str(self.state), "--export-html", str(out_html), "--json")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        res = json.loads(proc.stdout)
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "export_html")
        self.assertEqual(stat.S_IMODE(os.lstat(out_html).st_mode), 0o600)
        self.assertEqual(before_state, _snapshot_tree_with_mtime(self.state))

        html_text = out_html.read_text(encoding="utf-8")
        self.assertNotIn("</script><script>", html_text)
        self.assertNotIn(self.xss_payload, html_text)
        self.assertIn("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e", html_text)
        self.assertNotIn(self.fake_api_key, html_text)
        self.assertIn("[REDACTED]", html_text)
        self.assertIn('id="vesper-offline-data"', html_text)

    def test_idle_auto_shutdown_and_slow_tcp_socket_does_not_hang(self) -> None:
        # 1. CLI idle timeout exits cleanly < 2.5s
        t0 = time.monotonic()
        proc = self._cli("ui", "--port", "0", "--no-open", "--idle-timeout", "0.4", "--workspace", str(self.ws), "--state-dir", str(self.state), "--json")
        elapsed = time.monotonic() - t0
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertLess(elapsed, 2.5, msg=f"Idle auto-shutdown took too long: {elapsed:.2f}s")
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"])
        self.assertEqual(out["shutdown_reason"], "idle_timeout")

        # 2. Slow idle raw TCP socket must NOT block server shutdown
        srv = cockpit_mod.create_cockpit_server(port=0, idle_timeout=0.4, workspace=self.ws, state_dir=self.state)
        port = srv.bound_port
        stop_ev = threading.Event()

        def _wd() -> None:
            while not stop_ev.wait(0.05):
                if srv.idle_elapsed() >= 0.4:
                    srv.shutdown()
                    return

        threading.Thread(target=_wd, daemon=True).start()
        srv_th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        srv_th.start()
        slow_sock = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            slow_sock.sendall(b"GET / HTTP/1.1\r\n")  # incomplete slowloris request
            t_start = time.monotonic()
            srv_th.join(timeout=2.5)
            self.assertFalse(srv_th.is_alive(), "Server hung on slowloris TCP socket")
            srv.server_close()
            self.assertLess(time.monotonic() - t_start, 2.5)
        finally:
            stop_ev.set()
            slow_sock.close()

    def test_server_bind_skips_dns_getfqdn_and_half_open_socket_closes_on_idle_shutdown(self) -> None:
        # Regression lock for macOS CI 35.32s timeout:
        # (a) CockpitHTTPServer bind must never invoke socket.getfqdn() (35s mDNS/DNS stall on macOS runners);
        # (b) Half-open zero-byte raw TCP connections must be forcibly closed within idle_timeout window.
        fqdn_calls: List[str] = []
        orig_getfqdn = socket.getfqdn

        def _SlowDnsTrap(name: str = "") -> str:
            fqdn_calls.append(name)
            time.sleep(2.6)
            return "stalled.local"

        socket.getfqdn = _SlowDnsTrap  # type: ignore[assignment]
        try:
            t0 = time.monotonic()
            srv = cockpit_mod.create_cockpit_server(port=0, idle_timeout=0.3, workspace=self.ws, state_dir=self.state)
            bind_elapsed = time.monotonic() - t0
        finally:
            socket.getfqdn = orig_getfqdn  # type: ignore[assignment]

        try:
            self.assertEqual(fqdn_calls, [], msg="CockpitHTTPServer called socket.getfqdn during bind")
            self.assertLess(bind_elapsed, 0.5, msg=f"Server bind stalled: {bind_elapsed:.2f}s")
            self.assertEqual(srv.server_name, "127.0.0.1")

            port = srv.bound_port
            stop_ev = threading.Event()

            def _wd() -> None:
                while not stop_ev.wait(0.03):
                    if srv.idle_elapsed() >= 0.3:
                        srv.shutdown()
                        return

            threading.Thread(target=_wd, daemon=True).start()
            srv_th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            srv_th.start()

            half_open = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            half_open.settimeout(2.0)
            try:
                # Zero bytes sent (pure half-open silent TCP connection on macOS BSD socket)
                t_wait = time.monotonic()
                srv_th.join(timeout=1.5)
                self.assertFalse(srv_th.is_alive(), "serve_forever hung on silent half-open TCP socket")
                srv.server_close()
                try:
                    eof = half_open.recv(16)
                except OSError:
                    eof = b""
                peer_close_elapsed = time.monotonic() - t_wait
                self.assertEqual(eof, b"")
                self.assertLess(
                    peer_close_elapsed,
                    1.5,
                    msg=f"Half-open client socket remained open for {peer_close_elapsed:.2f}s after server_close",
                )
            finally:
                stop_ev.set()
                half_open.close()
        finally:
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
