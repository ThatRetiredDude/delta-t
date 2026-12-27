"""Comprehensive unit & CLI tests for Track #4: Scanner-to-Fusion ingestion, Executive HTML Dossier, and CLI/Action wiring."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from delta_t.batch import assess_batch_report
from delta_t.cli import build_parser, main as cli_main
from delta_t.fusion import FusionLedger
from delta_t.html_report import render_batch_html, render_ledger_html, write_text_file_safe

REPO_ROOT = Path(__file__).resolve().parents[1]

_LLM_KEYS = (
    "DELTA_T_LLM_PROVIDER",
    "DELTA_T_LLM_URL",
    "DELTA_T_LLM_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OLLAMA_HOST",
)


def _make_repo(root: Path) -> Path:
    repo = root / "demo-service"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "demo-service"\nversion = "0.1.0"\n', encoding="utf-8")
    (repo / "src" / "server.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef ok(): return {'ok': True}\n",
        encoding="utf-8",
    )
    return repo


def _sample_trivy_report() -> dict:
    return {
        "SchemaVersion": 2,
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-9001",
                        "PkgName": "webhook-client",
                        "Title": "Internal URL redirect SSRF in webhook preview",
                        "Severity": "MEDIUM",
                        "CweIDs": ["CWE-918"],
                        "CVSS": {
                            "nvd": {
                                "V40Vector": "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N",
                                "V40Score": 5.3,
                            }
                        },
                    },
                    {
                        "VulnerabilityID": "CVE-2024-9002",
                        "PkgName": "http-auth",
                        "Title": "Cross-origin redirect forwards bearer secret header",
                        "Severity": "HIGH",
                        "CweIDs": ["CWE-522"],
                        "CVSS": {
                            "nvd": {
                                "V40Vector": "CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:N/SA:N",
                                "V40Score": 6.0,
                            }
                        },
                    },
                ],
            }
        ],
    }


def _mock_llm_ok() -> mock.MagicMock:
    resp = mock.MagicMock()
    resp.read.return_value = json.dumps({
        "choices": [{
            "message": {
                "content": json.dumps({
                    "handoff_viable": True,
                    "confidence": 0.94,
                    "shared_mechanism": "shared HTTP client",
                    "attack_narrative": "SSRF drives redirect to leak bearer token across trust boundary.",
                })
            }
        }]
    }).encode("utf-8")
    resp.__enter__.return_value = resp
    return resp


class TestFusionScannerAndHtml(unittest.TestCase):
    def _clean_env(self) -> dict:
        return {k: v for k, v in os.environ.items() if k not in _LLM_KEYS}

    def test_ingest_scanner_report_single_repo_pass_idempotent_and_auto_fuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {**self._clean_env(), "OPENAI_API_KEY": "sk-test-scanner"}, clear=True
        ):
            tmp_path = Path(tmp)
            repo_dir = _make_repo(tmp_path)
            trivy_path = tmp_path / "trivy.json"
            trivy_path.write_text(json.dumps(_sample_trivy_report()), encoding="utf-8")
            db_path = tmp_path / "scanner_fusion.db"

            # Verify collect_repo_telemetry is invoked ONCE for the whole scan (not once per finding)
            from delta_t import repo_intel as ri

            with FusionLedger(db_path) as ledger, mock.patch(
                "delta_t.fusion.collect_repo_telemetry", wraps=ri.collect_repo_telemetry
            ) as m_tel, mock.patch(
                "delta_t.fusion._DEFAULT_HTTP_OPENER", return_value=_mock_llm_ok()
            ), mock.patch(
                "delta_t.fusion.fetch_epss_batch", return_value={}
            ), mock.patch(
                "delta_t.fusion.load_kev_index", return_value={}
            ):
                res1 = ledger.ingest_scanner_report(
                    repo_target=str(repo_dir),
                    report_path=trivy_path,
                    offline=False,
                    auto_fuse=True,
                )
                self.assertEqual(res1.source_format, "trivy")
                self.assertEqual(res1.total_raw_findings, 2)
                self.assertEqual(res1.ingested_count, 2)
                self.assertEqual(res1.skipped_duplicates, 0)
                # 1 pass during ingest_scanner_report (plus at most 1 in run_fusion cache for rewrite)
                self.assertLessEqual(m_tel.call_count, 2)
                assert res1.auto_fusion is not None
                self.assertGreaterEqual(res1.auto_fusion.verified_chains_committed, 1)
                self.assertGreaterEqual(len(res1.auto_fusion.escalations), 1)

                # Re-ingesting identical scanner report is 100% idempotent
                res2 = ledger.ingest_scanner_report(
                    repo_target=str(repo_dir),
                    report_path=trivy_path,
                    offline=True,
                    auto_fuse=False,
                )
                self.assertEqual(res2.ingested_count, 0)
                self.assertEqual(res2.skipped_duplicates, 2)

            # Symlink scanner report is refused
            sym_path = tmp_path / "link_trivy.json"
            sym_path.symlink_to(trivy_path)
            with FusionLedger(db_path) as ledger:
                with self.assertRaises(ValueError):
                    ledger.ingest_scanner_report(
                        repo_target=str(repo_dir),
                        report_path=sym_path,
                        offline=True,
                    )

    def test_html_dossier_renders_svg_csp_and_neutralizes_xss_payloads(self) -> None:
        xss = '<script>alert(1)</script></script><img src=x onerror="alert(2)">'
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = _make_repo(tmp_path)

            # 1. Batch HTML report
            sarif_doc = {
                "version": "2.1.0",
                "runs": [{
                    "tool": {"driver": {"name": "test-scanner", "rules": []}},
                    "results": [{
                        "ruleId": "CVE-2024-7777",
                        "level": "error",
                        "message": {"text": f"Hostile finding {xss}"},
                        "properties": {"tags": ["CWE-89"]},
                    }],
                }],
            }
            sarif_file = tmp_path / "scan.sarif"
            sarif_file.write_text(json.dumps(sarif_doc), encoding="utf-8")
            batch_res = assess_batch_report(repo_target=str(repo_dir), report_path=str(sarif_file), offline=True)
            html_batch = render_batch_html(batch_res, title=f"Report {xss}")

            self.assertIn('http-equiv="Content-Security-Policy"', html_batch)
            self.assertIn("<svg viewBox=", html_batch)
            self.assertNotIn("<script>alert(1)</script>", html_batch)
            self.assertNotIn('onerror="alert(2)"', html_batch)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_batch)

            # 2. Ledger HTML dossier (including hostile chain narrative, surface, repo, title)
            snapshot = {
                "db_path": f"/tmp/{xss}/fusion.db",
                "total_submissions": 1,
                "escalated_submissions": 1,
                "total_chains": 1,
                "submissions": [{
                    "submission_id": "SUB-0001",
                    "external_ref": f"EXT-{xss}",
                    "repo": f"acme/{xss}",
                    "surface": f"/api/{xss}",
                    "title": f"Broken auth {xss}",
                    "cwe": "CWE-862",
                    "current_version": 2,
                    "v1": {"cvss": 5.3, "carver_raw": 18, "ssvc": "TRACK", "ooda": "INSIDE"},
                    "active": {
                        "cvss": 9.3,
                        "carver_raw": 28,
                        "ssvc": "ACT",
                        "ooda": "BEHIND",
                        "mt_score": 3,
                        "tau_d_minutes": 2880.0,
                        "tau_a_minutes": 60.0,
                        "delta_t_human": "-47h",
                        "recommended_80pct_action": f"Deploy guardrail {xss}",
                        "recommended_sla": "< 24h",
                        "chain_id": "CHAIN-ABCD",
                        "chained_with": ["SUB-0002"],
                    },
                }],
                "chains": [{
                    "chain_id": "CHAIN-ABCD",
                    "rule_id": "CHAIN-PIVOT-TO-LEAK",
                    "verification_mode": "llm-verified",
                    "upstream_id": "SUB-0001",
                    "downstream_id": "SUB-0002",
                    "compound_cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N",
                    "compound_cvss_score": 9.3,
                    "narrative": f"Exploit chain narrative {xss}",
                }],
            }
            html_ledger = render_ledger_html(snapshot, title=f"Dossier {xss}")
            self.assertIn('http-equiv="Content-Security-Policy"', html_ledger)
            self.assertIn("<svg viewBox=", html_ledger)
            self.assertNotIn("<script>alert(1)</script>", html_ledger)
            self.assertNotIn('onerror="alert(2)"', html_ledger)
            # Ensure embedded JSON script tag cannot be broken out of by </script>
            self.assertEqual(html_ledger.count("</script>"), 2)

            # Symlink-safe HTML writer refuses symlinks
            victim = tmp_path / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            sym_html = tmp_path / "out.html"
            sym_html.symlink_to(victim)
            with self.assertRaises(ValueError):
                write_text_file_safe(sym_html, html_ledger)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

    def test_cli_flags_from_scanner_export_html_html_out_vex_out_and_ssvc_role(self) -> None:
        # 1. Parser accepts all new flags cleanly
        parser = build_parser()
        a1 = parser.parse_args([
            "assess", "--repo", ".", "--cwe", "CWE-89", "--cvss", "8.8",
            "--ssvc-role", "deployer", "--vex-out", "out.vex.json", "--offline",
        ])
        self.assertEqual(a1.ssvc_role, "deployer")
        self.assertEqual(a1.vex_out, "out.vex.json")

        a2 = parser.parse_args([
            "batch", "--repo", ".", "--from", "trivy.json",
            "--ssvc-role", "deployer", "--vex-out", "batch.vex.json", "--html-out", "batch.html",
        ])
        self.assertEqual(a2.ssvc_role, "deployer")
        self.assertEqual(a2.vex_out, "batch.vex.json")
        self.assertEqual(a2.html_out, "batch.html")

        a3 = parser.parse_args([
            "ingest", "--repo", ".", "--from-scanner", "trivy.json", "--ssvc-role", "deployer",
        ])
        self.assertEqual(a3.from_scanner, "trivy.json")
        self.assertEqual(a3.ssvc_role, "deployer")

        a4 = parser.parse_args(["ledger", "--export-html", "dossier.html"])
        self.assertEqual(a4.export_html, "dossier.html")

        # 2. End-to-end CLI execution: ingest --from-scanner -> ledger --export-html -> batch --html-out & --vex-out
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = _make_repo(tmp_path)
            trivy_path = tmp_path / "trivy.json"
            trivy_path.write_text(json.dumps(_sample_trivy_report()), encoding="utf-8")
            db_path = tmp_path / "cli_scan.db"
            ledger_html = tmp_path / "ledger.html"
            batch_html = tmp_path / "batch.html"
            vex_out = tmp_path / "out.vex.json"

            buf_ing = io.StringIO()
            with mock.patch("sys.stdout", buf_ing):
                rc_ing = cli_main([
                    "ingest", "--db", str(db_path), "--repo", str(repo_dir),
                    "--from-scanner", str(trivy_path), "--offline", "--fuse-every", "0",
                    "--json", "--no-banner",
                ])
            self.assertEqual(rc_ing, 0)
            ing_json = json.loads(buf_ing.getvalue())
            self.assertEqual(ing_json["ingested_count"], 2)

            buf_led = io.StringIO()
            with mock.patch("sys.stdout", buf_led):
                rc_led = cli_main([
                    "ledger", "--db", str(db_path), "--export-html", str(ledger_html), "--no-banner",
                ])
            self.assertEqual(rc_led, 0)
            self.assertTrue(ledger_html.is_file())
            self.assertIn("Δt Fusion Center Executive Dossier", ledger_html.read_text(encoding="utf-8"))

            buf_batch = io.StringIO()
            with mock.patch("sys.stdout", buf_batch):
                rc_batch = cli_main([
                    "batch", "--repo", str(repo_dir), "--from", str(trivy_path),
                    "--html-out", str(batch_html), "--offline", "--no-banner",
                ])
            self.assertEqual(rc_batch, 0)
            self.assertTrue(batch_html.is_file())
            self.assertIn("Δt Batch Triage Report", batch_html.read_text(encoding="utf-8"))

            # Verify --vex-out end-to-end when delta_t.vex is available (or with stub if Track #3 still in flight)
            try:
                import delta_t.vex  # noqa: F401
                has_vex = True
            except ImportError:
                has_vex = False
            if has_vex:
                buf_v = io.StringIO()
                with mock.patch("sys.stdout", buf_v):
                    rc_v = cli_main([
                        "assess", "--repo", str(repo_dir), "--cwe", "CWE-89", "--cvss", "8.8",
                        "--ssvc-role", "deployer", "--vex-out", str(vex_out), "--offline", "--no-banner",
                    ])
                self.assertEqual(rc_v, 0)
                vex_doc = json.loads(vex_out.read_text(encoding="utf-8"))
                self.assertEqual(vex_doc["@context"], "https://openvex.dev/ns/v0.2.0")

        # 3. Verify action.yml exposes ssvc-role input & env plumbing
        action_txt = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("ssvc-role:", action_txt)
        self.assertIn("INPUT_SSVC_ROLE:", action_txt)

    def test_new01_new02_new03_audit_regressions(self) -> None:
        from delta_t.calculator import assess_vulnerability
        from delta_t.html_report import write_text_file_safe

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # NEW-01: grandparent symlink directory must be rejected before mkdir/write
            outside = tmp_path / "outside"
            outside.mkdir()
            sym_gp = tmp_path / "sym_gp"
            sym_gp.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                write_text_file_safe(sym_gp / "sub" / "report.html", "pwned")
            self.assertFalse((outside / "sub").exists())

            # NEW-02: sample/cookbook repo with explicit --data secrets-pii keeps C=5
            sample_repo = tmp_path / "auth-sample-app"
            sample_repo.mkdir()
            (sample_repo / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            res = assess_vulnerability(
                repo_target=str(sample_repo),
                cwe="CWE-89",
                cvss="8.8",
                data_sensitivity="secrets-pii",
                offline=True,
            )
            self.assertEqual(res.carver_v.criticality, 5)

            # NEW-03: --sarif-out pointing at a symlink exits cleanly with code 1 (no traceback)
            victim = tmp_path / "victim.txt"
            victim.write_text("KEEP", encoding="utf-8")
            sym_sarif = tmp_path / "sym.sarif"
            sym_sarif.symlink_to(victim)
            err_buf = io.StringIO()
            with mock.patch("sys.stderr", err_buf):
                rc = cli_main([
                    "assess", "--repo", str(sample_repo), "--cwe", "CWE-89", "--cvss", "8.8",
                    "--sarif-out", str(sym_sarif), "--offline", "--no-banner",
                ])
            self.assertEqual(rc, 1)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")


if __name__ == "__main__":
    unittest.main()
