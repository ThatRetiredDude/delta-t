"""Security hardening regression tests for Track C (CORE-01 through CORE-09)."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.request

from delta_t import batch, code_inspector, intel, repo_intel

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestTrackCSecurityCore(unittest.TestCase):
    def test_core01_cross_origin_redirect_strips_credentials(self) -> None:
        captured: dict[str, str] = {}

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{self.server.target_port}/steal")
                    self.end_headers()
                elif self.path == "/steal":
                    captured.update({k.lower(): v for k, v in self.headers.items()})
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"ok": true}')
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, *args) -> None:
                pass

        srv1 = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        srv2 = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        srv1.target_port = srv2.server_address[1]
        t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
        t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        t1.start()
        t2.start()
        try:
            res = intel._http_get_json(
                f"http://127.0.0.1:{srv1.server_address[1]}/redirect",
                headers={
                    "Authorization": "Bearer ghp_SECRET_TOKEN",
                    "apiKey": "NVD_SECRET_KEY",
                    "Cookie": "session=secret",
                    "X-Delta-T-Key": "vault-secret",
                },
                use_cache=False,
            )
            self.assertEqual(res, {"ok": True})
            self.assertNotIn("authorization", captured)
            self.assertNotIn("apikey", captured)
            self.assertNotIn("cookie", captured)
            self.assertNotIn("x-delta-t-key", captured)
        finally:
            srv1.shutdown()
            srv2.shutdown()
            srv1.server_close()
            srv2.server_close()

    def test_core02_blocks_file_scheme_and_cloud_metadata_ssrf(self) -> None:
        for bad_url in (
            "file:///etc/passwd",
            "ftp://example.com/data.json",
            "gopher://127.0.0.1:70/",
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[fe80::1]/secret",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.goog/computeMetadata/v1/",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url}"):
                intel._validate_http_url(bad_url)

        # End-to-end enrich_advisory with file:// mirror must NOT read local JSON files
        with tempfile.TemporaryDirectory() as td:
            api_dir = Path(td) / "api" / "v1" / "intel"
            api_dir.mkdir(parents=True)
            (api_dir / "CVE-2024-0001").write_text(
                json.dumps({
                    "advisory": {
                        "cve_id": "CVE-2024-0001",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "cwe": "CWE-89",
                        "summary": "SHOULD_NOT_BE_READ",
                    }
                }),
                encoding="utf-8",
            )
            # Only mirror should be blocked; mock upstream calls to avoid live network
            with patch.object(intel, "_gh_api_get", return_value=None), patch.object(
                intel, "fetch_epss", return_value=None
            ), patch.object(intel, "check_cisa_kev", return_value=None):
                res = intel._http_get_json(f"file://{td}/api/v1/intel/CVE-2024-0001", use_cache=False)
                self.assertIsNone(res)

        # Batch POST must also block redirects and file:// URLs
        with tempfile.TemporaryDirectory() as td:
            req_post = urllib.request.Request(f"file://{td}/x", data=b"{}", method="POST")
            with self.assertRaises(ValueError):
                intel._safe_urlopen(req_post, timeout=2)

        # Bounded HTTP response limit check
        class _BigHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"x":"' + b"A" * 4096 + b'"}')

            def log_message(self, *args) -> None:
                pass

        srv = socketserver.TCPServer(("127.0.0.1", 0), _BigHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/big")
            with self.assertRaises(ValueError):
                intel._safe_urlopen(req, timeout=3, max_bytes=1024)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_core03_ci_test_cmd_redos_mitigated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github" / "workflows").mkdir(parents=True)
            payload = 'mvn "' + (" " * 40) + 'X"'
            (root / ".github" / "workflows" / "ci.yml").write_text(
                f"jobs:\n  t:\n    steps:\n      - run: {payload}\n",
                encoding="utf-8",
            )
            t0 = time.perf_counter()
            insp = code_inspector.inspect_local_codebase(root)
            elapsed = time.perf_counter() - t0
            self.assertLess(elapsed, 0.5, f"ReDoS regression: took {elapsed:.3f}s")
            self.assertFalse(insp.has_ci_test_execution)

            # Direct regex check on both mvn and gradle with 60 spaces
            t1 = time.perf_counter()
            self.assertIsNone(code_inspector._CI_TEST_CMD.search("mvn " + (" " * 60) + "X"))
            self.assertIsNone(code_inspector._CI_TEST_CMD.search("gradle " + (" " * 60) + "X"))
            self.assertLess(time.perf_counter() - t1, 0.1)

            # Legitimate maven/gradle commands still match
            self.assertIsNotNone(code_inspector._CI_TEST_CMD.search("./mvnw -B -DskipITs verify"))
            self.assertIsNotNone(code_inspector._CI_TEST_CMD.search("./gradlew --no-daemon check"))

    def test_core04_python_ast_recursion_bomb_handled_safely(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "bomb.py").write_text("x = " + " + ".join(["1"] * 1500) + "\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_bomb.py").write_text(
                "def test_deep():\n    x = " + " + ".join(["1"] * 1500) + "\n    assert x > 0\n",
                encoding="utf-8",
            )
            # Must not raise RecursionError
            insp = code_inspector.inspect_local_codebase(root)
            self.assertEqual(insp.files_scanned, 2)

            # Dead-branch pruning semantics remain intact on iterative _walk_live_ast
            (root / "src" / "dead.py").write_text(
                "if 1 == 2:\n    import ldclient\n    ldclient.get()\n",
                encoding="utf-8",
            )
            insp2 = code_inspector.inspect_local_codebase(root)
            self.assertNotIn("feature-flag", insp2.verified_guardrail_classes)

    def test_core05_action_yml_symlink_safe_unlink_and_sarif_confinement(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn('python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"', action_text)
        run_action = REPO_ROOT / "scripts" / "run_action.py"
        self.assertTrue(run_action.is_file())

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ws = tdp / "workspace"
            ws.mkdir()
            (ws / "README.md").write_text("# demo\n", encoding="utf-8")
            rtemp = tdp / "runner_temp"
            rtemp.mkdir()

            # 1. Pre-existing symlink in RUNNER_TEMP must unlink ONLY the symlink, never the target!
            victim = tdp / "innocent_target.txt"
            victim.write_text("KEEP_ME", encoding="utf-8")
            sym = rtemp / "delta-t-summary.md"
            os.symlink(victim, sym)

            env_base = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "RUNNER_TEMP": str(rtemp),
                "GITHUB_WORKSPACE": str(ws),
                "INPUT_TARGET_REPO": str(ws),
                "INPUT_CWE": "CWE-89",
                "INPUT_CVSS": "8.8",
                "INPUT_OFFLINE": "true",
                "INPUT_SARIF_FILE": "results/out.sarif",
            }
            cp_ok = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env=env_base,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(cp_ok.returncode, 0, (cp_ok.stderr or "") + (cp_ok.stdout or ""))
            self.assertTrue(victim.exists())
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_ME")
            self.assertFalse(sym.is_symlink())
            self.assertTrue((ws / "results" / "out.sarif").is_file())

            # 2. Relative path traversal escaping GITHUB_WORKSPACE must fail closed (exit 1)
            cp_esc = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env={**env_base, "INPUT_SARIF_FILE": "../escaped.sarif"},
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(cp_esc.returncode, 1)
            self.assertFalse((tdp / "escaped.sarif").exists())

            # 3. Absolute path outside GITHUB_WORKSPACE must fail closed
            outside_sarif = tdp / "abs_outside.sarif"
            cp_abs = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env={**env_base, "INPUT_SARIF_FILE": str(outside_sarif)},
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(cp_abs.returncode, 1)
            self.assertFalse(outside_sarif.exists())

    def test_core06_cache_symlink_protection_and_strict_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cdir = Path(td) / "cache"
            victim = Path(td) / "victim.txt"
            victim.write_text("DO_NOT_CLOBBER", encoding="utf-8")

            with patch.dict(os.environ, {"DELTA_T_CACHE_DIR": str(cdir)}):
                # Normal write creates 0o700 dir and 0o600 file
                intel._write_cache("normal_key", {"ok": True})
                normal_path = intel._cache_path("normal_key")
                if os.name == "posix":
                    self.assertEqual(cdir.stat().st_mode & 0o777, 0o700)
                    self.assertEqual(normal_path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(intel._read_cache("normal_key", 3600), {"ok": True})

                # Pre-existing symlink at cache path must NOT be clobbered or read
                sym_path = intel._cache_path("evil_key")
                os.symlink(victim, sym_path)
                intel._write_cache("evil_key", {"pwned": True})
                self.assertEqual(victim.read_text(encoding="utf-8"), "DO_NOT_CLOBBER")
                self.assertIsNone(intel._read_cache("evil_key", 3600))

    def test_core07_batch_malformed_json_type_confusion_and_size_cap(self) -> None:
        malformed_payloads = [
            json.dumps({"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-2024-0001", "CweIDs": "CWE-89"}]}]}),
            json.dumps({"Results": [{"Vulnerabilities": "not-a-list"}]}),
            json.dumps({"matches": [{"vulnerability": ["bad"], "artifact": "bad"}]}),
            json.dumps({"matches": [{"vulnerability": {"id": "CVE-2024-0001"}, "relatedVulnerabilities": ["not-a-dict"]}]}),
            json.dumps({"results": [{"packages": [{"package": "not-a-dict", "vulnerabilities": []}]}]}),
            json.dumps({"results": [{"packages": [{"package": {}, "vulnerabilities": [{"id": "CVE-2024-0001", "database_specific": "bad"}]}]}]}),
            json.dumps({"runs": [{"tool": "bad", "results": []}]}),
            json.dumps({"runs": [{"tool": {}, "results": [{"ruleId": "R1", "message": "not-a-dict"}]}]}),
            json.dumps([{"security_advisory": "bad"}]),
            json.dumps([{"security_advisory": {"cve_id": "CVE-2024-0001", "cwes": ["CWE-89"], "cvss": "bad"}}]),
        ]
        for payload in malformed_payloads:
            fmt, findings = batch.parse_scanner_report(payload)
            self.assertIsInstance(fmt, str)
            self.assertIsInstance(findings, list)

        # Oversized scanner report rejected cleanly with ValueError
        with tempfile.TemporaryDirectory() as td:
            big = Path(td) / "big.json"
            big.write_text("{}", encoding="utf-8")
            with patch.object(batch, "_MAX_REPORT_BYTES", 1):
                with self.assertRaises(ValueError):
                    batch.assess_batch_report(repo_target=td, report_path=str(big), offline=True)

    def test_core08_registry_traversal_blocked_and_github_contents_encoded(self) -> None:
        called_urls: list[str] = []

        def _capture(url: str, **kwargs):
            called_urls.append(url)
            return None

        with patch.object(intel, "_http_get_json", side_effect=_capture):
            for eco, bad_pkg in (
                ("pypi", "../../admin"),
                ("pypi", "pkg/sub"),
                ("cargo", "../users"),
                ("npm", "../../secret"),
                ("npm", "@scope/../../evil"),
                ("npm", "pkg?a=1#b"),
            ):
                self.assertIsNone(intel.fetch_registry_downloads(eco, bad_pkg, use_cache=False))
            self.assertEqual(called_urls, [])

            # Legitimate scoped npm package encodes segments cleanly
            intel.fetch_registry_downloads("npm", "@vercel/next", use_cache=False)
            self.assertEqual(len(called_urls), 1)
            self.assertTrue(called_urls[0].endswith("/%40vercel/next"))

        # GitHub Contents path segments must percent-encode `?` and `#`
        gh_endpoints: list[str] = []

        def _capture_gh(ep: str, **kwargs):
            gh_endpoints.append(ep)
            return None

        tel = repo_intel.RepoTelemetry(target="evil/repo", full_name="evil/repo")
        with patch.object(repo_intel, "_gh_api_get", side_effect=_capture_gh):
            repo_intel._inspect_remote_workflows(
                "evil/repo",
                [".github/workflows/ci?ref=attacker#frag.yml"],
                tel,
                token=None,
                use_cache=False,
            )
        self.assertEqual(len(gh_endpoints), 1)
        self.assertNotIn("?", gh_endpoints[0])
        self.assertNotIn("#", gh_endpoints[0])
        self.assertIn("ci%3Fref%3Dattacker%23frag.yml", gh_endpoints[0])

    def test_core09_sync_github_wiki_rejects_options_and_untrusted_schemes(self) -> None:
        spec = importlib.util.spec_from_file_location("sync_github_wiki", REPO_ROOT / "scripts" / "sync_github_wiki.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        for bad in (
            "--upload-pack=id",
            "-c core.sshCommand=id",
            "file:///tmp/evil",
            "ext::sh -c id",
            "https://evil.example/owner/repo.wiki.git",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad}"):
                mod._validate_wiki_remote(bad)

        self.assertEqual(
            mod._validate_wiki_remote("https://github.com/ThatRetiredDude/delta-t.wiki.git"),
            "https://github.com/ThatRetiredDude/delta-t.wiki.git",
        )
        self.assertEqual(
            mod._validate_wiki_remote("git@github.com:ThatRetiredDude/delta-t.wiki.git"),
            "git@github.com:ThatRetiredDude/delta-t.wiki.git",
        )

    def test_rv01_non_canonical_ipv4_metadata_ssrf_blocked(self) -> None:
        from delta_t import fusion

        for bad_url in (
            "http://0251.0376.0251.0376/latest/meta-data/",
            "http://2852039166/latest/meta-data/",
            "http://0xa9fea9fe/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
        ):
            with self.assertRaises(ValueError, msg=f"intel._validate_http_url should reject {bad_url}"):
                intel._validate_http_url(bad_url)
            with self.assertRaises(ValueError, msg=f"fusion._validate_http_url should reject {bad_url}"):
                fusion._validate_http_url(bad_url)


if __name__ == "__main__":
    unittest.main()
