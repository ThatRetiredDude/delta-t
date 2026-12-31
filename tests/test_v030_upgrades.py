"""End-to-end tests for all five Δt 0.3.0 upgrades (zero external dependencies)."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from delta_t import (  # noqa: E402
    __version__,
    assess_batch_report,
    assess_vulnerability,
    assessments_to_sarif,
    catalog_size,
    get_cwe_profile,
    parse_scanner_report,
    resolve_vrt,
)
from delta_t.cli import main as cli_main  # noqa: E402


class TestV030Upgrades(unittest.TestCase):
    def test_version_is_030_pre_beta_and_zero_non_stdlib_imports(self) -> None:
        self.assertEqual(__version__, "0.4.5")
        # `tomllib` joined stdlib in Python 3.11 and is guarded by a Python 3.10 stdlib fallback in config.py.
        stdlib = set(sys.stdlib_module_names) | {"tomllib"}
        pkg_dir = REPO_ROOT / "src" / "delta_t"
        import ast

        for py in pkg_dir.rglob("*.py"):
            tree = ast.parse(py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertIn(root, stdlib, f"Non-stdlib import {root!r} in {py.name}")
                elif isinstance(node, ast.ImportFrom) and (node.level or 0) == 0 and node.module:
                    root = node.module.split(".")[0]
                    self.assertIn(root, stdlib, f"Non-stdlib import {root!r} in {py.name}")

    def test_expanded_cwe_catalog_and_native_vrt_monotonicity(self) -> None:
        self.assertGreaterEqual(catalog_size(), 150)
        for cid, expected_fam in (
            ("CWE-121", "memory-safety"),
            ("CWE-122", "memory-safety"),
            ("CWE-415", "memory-safety"),
            ("CWE-88", "injection-rce"),
            ("CWE-522", "secrets-auth"),
            ("CWE-539", "secrets-auth"),
            ("CWE-693", "secrets-auth"),
            ("CWE-1021", "client-web"),
        ):
            prof = get_cwe_profile(cid)
            self.assertEqual(prof.cwe_id, cid)
            self.assertEqual(prof.family, expected_fam)
            self.assertNotIn("Standard Heuristic Profile", prof.name)

        self.assertEqual(resolve_vrt("P1").priority, 1)
        self.assertEqual(resolve_vrt("idor").default_cwe, "CWE-639")
        self.assertEqual(resolve_vrt("sqli").default_cwe, "CWE-89")
        self.assertEqual(resolve_vrt("server_side_request_forgery_ssrf").default_cwe, "CWE-918")

        with tempfile.TemporaryDirectory() as tmp:
            scores = []
            for tier in ("P1", "P2", "P3", "P4", "P5"):
                res = assess_vulnerability(
                    repo_target=tmp,
                    vrt=tier,
                    exposure="internet",
                    mission_tier="prod",
                    offline=True,
                )
                scores.append(res.carver_v.raw_total)
            self.assertEqual(scores, sorted(scores, reverse=True), f"Expected strict P1..P5 descent, got {scores}")
            self.assertGreater(scores[0], scores[-1] + 6)

            # CLI --vrt + --json output check
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["assess", "--repo", tmp, "--vrt", "idor", "--offline", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["inputs"]["cwe"]["id"], "CWE-639")
            self.assertEqual(payload["inputs"]["extra_factors"]["vrt"]["tier"], "P2")

    def test_kev_ransomware_epss_percentile_and_confidence_intervals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Standard KEV vs KEV + Ransomware campaign velocity (30m -> 15m)
            res_kev = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="prod",
                in_kev=True,
                offline=True,
            )
            res_rw = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="prod",
                in_kev=True,
                kev_ransomware=True,
                offline=True,
            )
            assert res_kev.carver_v.ooda is not None
            assert res_rw.carver_v.ooda is not None
            self.assertEqual(res_kev.carver_v.ooda.tau_a_minutes, 30.0)
            self.assertEqual(res_rw.carver_v.ooda.tau_a_minutes, 15.0)
            self.assertTrue(res_rw.carver_v.ooda.kev_ransomware)
            self.assertLess(res_rw.carver_v.ooda.tempo_band_min_minutes, res_rw.carver_v.ooda.delta_t_minutes)
            self.assertGreater(res_rw.carver_v.ooda.tempo_band_max_minutes, res_rw.carver_v.ooda.delta_t_minutes)
            v_rules = {e.rule_id for e in res_rw.audit_trail["V_vulnerability"]}
            self.assertIn("V-KEV-RANSOMWARE", v_rules)

            # EPSS >= 95th percentile elevates V to floor=4 even when raw EPSS is 0.06
            res_pct = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-539",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                epss=0.06,
                epss_percentile=0.97,
                offline=True,
            )
            self.assertGreaterEqual(res_pct.carver_v.vulnerability, 4)
            self.assertIn("V-EPSS-PCT95", {e.rule_id for e in res_pct.audit_trail["V_vulnerability"]})

    def test_2d_tempo_gate_and_pre_exploit_tempo_deficit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Unverified legacy repo (MT:2, τ_D=10d) on internet prod with no KEV/PoC -> SSVC=TRACK, OODA=BEHIND (ρ <= 0.25)
            res = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="prod",
                epss=0.03,
                offline=True,
            )
            self.assertEqual(res.carver_v.ssvc_decision, "TRACK")
            assert res.carver_v.ooda is not None
            self.assertEqual(res.carver_v.ooda.status, "BEHIND")
            self.assertTrue(res.carver_v.pre_exploit_tempo_deficit)
            self.assertIsNotNone(res.carver_v.readiness_advisory)
            self.assertIn("PRE-EXPLOIT TEMPO DEFICIT", res.carver_v.readiness_advisory or "")
            self.assertIn("BACKLOG", res.carver_v.operational_dispatch)

            # Sandbox never triggers pre_exploit_tempo_deficit
            res_sb = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="sandbox",
                epss=0.03,
                offline=True,
            )
            self.assertFalse(res_sb.carver_v.pre_exploit_tempo_deficit)

            # --fail-on ACT returns 0 (SSVC=TRACK), while --fail-on-tempo BEHIND returns 2!
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_ssvc = cli_main([
                    "assess", "--repo", tmp, "--cwe", "CWE-89",
                    "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "--exposure", "internet", "--mission-tier", "prod",
                    "--offline", "--no-banner", "--fail-on", "ACT",
                ])
                rc_tempo = cli_main([
                    "assess", "--repo", tmp, "--cwe", "CWE-89",
                    "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "--exposure", "internet", "--mission-tier", "prod",
                    "--offline", "--no-banner", "--fail-on-tempo", "BEHIND",
                ])
            self.assertEqual(rc_ssvc, 0)
            self.assertEqual(rc_tempo, 2)

    def test_dependency_reachability_dev_only_and_unimported_pruning(self) -> None:
        # 1. JS service where `vitest` is only in devDependencies, `lodash` is in dependencies but unimported, `express` is imported
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps({
                    "name": "my-api",
                    "private": True,
                    "dependencies": {"express": "^4.19.0", "lodash": "^4.17.21"},
                    "devDependencies": {"vitest": "^1.0.0"},
                }),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "server.js").write_text(
                'import express from "express";\nconst app = express();\napp.listen(3000);\n',
                encoding="utf-8",
            )

            cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            r_active = assess_vulnerability(repo_target=tmp, cwe="CWE-94", cvss=cvss, package="npm:express", offline=True)
            r_unimp = assess_vulnerability(repo_target=tmp, cwe="CWE-94", cvss=cvss, package="npm:lodash", offline=True)
            r_dev = assess_vulnerability(repo_target=tmp, cwe="CWE-94", cvss=cvss, package="npm:vitest", offline=True)

            self.assertEqual(r_active.carver_v.accessibility, 5)
            self.assertEqual(r_unimp.carver_v.accessibility, 3)
            self.assertIn("A-PKG-UNIMPORTED", {e.rule_id for e in r_unimp.audit_trail["A_accessibility"]})
            self.assertEqual(r_dev.carver_v.accessibility, 2)
            self.assertLessEqual(r_dev.carver_v.effect, 2)
            self.assertIn("A-DEV-DEP-ONLY", {e.rule_id for e in r_dev.audit_trail["A_accessibility"]})

        # 2. Python PyPI alias mapping (`pyyaml` -> `import yaml` in src vs `pytest-cov` in test-only)
        with tempfile.TemporaryDirectory() as tmp2:
            p2 = Path(tmp2)
            (p2 / "pyproject.toml").write_text(
                '[project]\nname = "worker-svc"\nversion = "0.1.0"\ndependencies = ["pyyaml>=6.0", "httpx>=0.27"]\n'
                '[project.optional-dependencies]\ndev = ["pytest-mock>=3.12"]\n',
                encoding="utf-8",
            )
            (p2 / "src").mkdir()
            (p2 / "src" / "main.py").write_text("import yaml\ndata = yaml.safe_load('a: 1')\n", encoding="utf-8")
            (p2 / "tests").mkdir()
            (p2 / "tests" / "test_main.py").write_text("import pytest_mock\ndef test_x():\n    assert 1 + 1 == 2\n", encoding="utf-8")

            cvss = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            r_yaml = assess_vulnerability(repo_target=tmp2, cwe="CWE-502", cvss=cvss, package="pypi:pyyaml", offline=True)
            r_httpx = assess_vulnerability(repo_target=tmp2, cwe="CWE-918", cvss=cvss, package="pypi:httpx", offline=True)
            r_pmock = assess_vulnerability(repo_target=tmp2, cwe="CWE-94", cvss=cvss, package="pypi:pytest-mock", offline=True)

            self.assertEqual(r_yaml.carver_v.accessibility, 5)
            self.assertEqual(r_httpx.carver_v.accessibility, 3)
            self.assertEqual(r_pmock.carver_v.accessibility, 2)

    def test_batch_scanner_ingestion_all_formats_and_action_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps({
                    "name": "checkout-svc",
                    "private": True,
                    "dependencies": {"express": "^4.18.0"},
                    "devDependencies": {"mocha": "^10.0.0"},
                }),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "index.js").write_text('const express = require("express");\nconst app = express();\n', encoding="utf-8")
            kev_path = root / "kev.json"
            kev_path.write_text(
                json.dumps({
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2024-99991",
                            "dateAdded": "2024-05-01",
                            "dueDate": "2024-05-22",
                            "knownRansomwareCampaignUse": "Known",
                        }
                    ]
                }),
                encoding="utf-8",
            )

            # 1. Trivy JSON with 1 active KEV runtime bug + 1 high-CVSS devDependency noise bug + duplicate entry
            trivy_path = root / "trivy.json"
            trivy_path.write_text(
                json.dumps({
                    "Results": [
                        {
                            "Target": "package-lock.json",
                            "Type": "npm",
                            "Vulnerabilities": [
                                {
                                    "VulnerabilityID": "CVE-2024-99992",
                                    "PkgName": "mocha",
                                    "CweIDs": ["CWE-1333"],
                                    "Severity": "HIGH",
                                    "CVSS": {"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "V3Score": 7.5}},
                                },
                                {
                                    "VulnerabilityID": "CVE-2024-99991",
                                    "PkgName": "express",
                                    "CweIDs": ["CWE-78"],
                                    "Severity": "CRITICAL",
                                    "CVSS": {"nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 9.8}},
                                },
                                {
                                    "VulnerabilityID": "CVE-2024-99991",
                                    "PkgName": "express",
                                    "Severity": "CRITICAL",
                                },
                            ],
                        }
                    ]
                }),
                encoding="utf-8",
            )

            batch = assess_batch_report(
                repo_target=tmp,
                report_path=str(trivy_path),
                exposure="internet",
                mission_tier="prod",
                kev_file=str(kev_path),
                offline=True,
            )
            self.assertEqual(batch.source_format, "trivy")
            self.assertEqual(batch.total_raw_findings, 3)
            self.assertEqual(len(batch.assessments), 2)
            # Ranked warfighter-first: active KEV runtime RCE (#1 ACT) ahead of dev-only ReDoS (#2 TRACK)
            self.assertEqual(batch.assessments[0].carver_v.ssvc_decision, "ACT")
            self.assertEqual(batch.assessments[1].carver_v.ssvc_decision, "TRACK")
            self.assertEqual(batch.assessments[1].carver_v.accessibility, 2)

            # Combined SARIF v2.1.0 export
            sarif_doc = assessments_to_sarif(batch.assessments)
            self.assertEqual(len(sarif_doc["runs"][0]["tool"]["driver"]["rules"]), 2)
            self.assertEqual(len(sarif_doc["runs"][0]["results"]), 2)
            self.assertEqual(sarif_doc["runs"][0]["results"][0]["ruleIndex"], 0)
            self.assertEqual(sarif_doc["runs"][0]["results"][1]["ruleIndex"], 1)

            # Verify Grype, OSV-Scanner, Dependabot, SARIF, and JSONL parsers
            fmt_g, fg = parse_scanner_report(json.dumps({
                "matches": [{"vulnerability": {"id": "CVE-2023-32681", "severity": "Medium"}, "artifact": {"name": "requests", "type": "python"}}]
            }))
            self.assertEqual(fmt_g, "grype")
            self.assertEqual(len(fg), 1)

            fmt_o, fo = parse_scanner_report(json.dumps({
                "results": [{"packages": [{"package": {"name": "next", "ecosystem": "npm"}, "vulnerabilities": [{"id": "GHSA-f82v-jwr5-mffw", "aliases": ["CVE-2025-29927"], "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}]}]}]}]
            }))
            self.assertEqual(fmt_o, "osv-scanner")
            self.assertEqual(fo[0].cve_id, "CVE-2025-29927")

            fmt_d, fd = parse_scanner_report(json.dumps([
                {"security_advisory": {"cve_id": "CVE-2024-3094", "severity": "critical", "cwes": [{"cwe_id": "CWE-506"}]}, "security_vulnerability": {"package": {"ecosystem": "pip", "name": "xz"}}}
            ]))
            self.assertEqual(fmt_d, "dependabot")
            self.assertEqual(fd[0].cwe_ids, ["CWE-506"])

            fmt_s, fs = parse_scanner_report(json.dumps(sarif_doc))
            self.assertEqual(fmt_s, "sarif")
            self.assertEqual(len(fs), 2)

            # CLI `delta-t batch` policy gate & JSON output
            jbuf = io.StringIO()
            with redirect_stdout(jbuf):
                rc = cli_main([
                    "batch", "--repo", tmp, "--from", str(trivy_path),
                    "--kev-file", str(kev_path), "--exposure", "internet",
                    "--mission-tier", "prod", "--offline", "--json", "--fail-on", "ACT",
                ])
            self.assertEqual(rc, 2)
            bjson = json.loads(jbuf.getvalue())
            self.assertEqual(bjson["summary"]["ssvc_counts"]["ACT"], 1)
            self.assertEqual(bjson["summary"]["ssvc_counts"]["TRACK"], 1)

            # action.yml scanner-report + fail-on-tempo check via isolated scripts/run_action.py
            action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
            self.assertIn('python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"', action_text)
            run_action = REPO_ROOT / "scripts" / "run_action.py"
            self.assertTrue(run_action.is_file())
            env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "RUNNER_TEMP": str(root),
                "INPUT_TARGET_REPO": tmp,
                "INPUT_SCANNER_REPORT": str(trivy_path),
                "INPUT_KEV_FILE": str(kev_path),
                "INPUT_EXPOSURE": "internet",
                "INPUT_MISSION_TIER": "prod",
                "INPUT_OFFLINE": "true",
                "INPUT_MT_ONLY": "false",
                "INPUT_SARIF_FILE": str(root / "delta-t" / "action-batch.sarif"),
                "INPUT_FAIL_ON_SSVC": "ACT",
            }
            proc = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc.returncode, 2, (proc.stderr or "") + (proc.stdout or ""))
            self.assertTrue((root / "delta-t" / "action-batch.sarif").is_file())

    def test_opt_in_intel_mirror_and_zero_default_phone_home(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def handle():\n    return 'ok'\n", encoding="utf-8")

            called_urls: list[str] = []

            class _FakeResp:
                def __init__(self, payload: dict) -> None:
                    self._raw = json.dumps(payload).encode("utf-8")

                def read(self) -> bytes:
                    return self._raw

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

            def _fake_urlopen(req, timeout=12):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                called_urls.append(url)
                if "/api/v1/intel/CVE-2025-29927" in url:
                    return _FakeResp({
                        "id": "CVE-2025-29927",
                        "advisory": {
                            "id": "CVE-2025-29927",
                            "cve_id": "CVE-2025-29927",
                            "ghsa_id": "GHSA-f82v-jwr5-mffw",
                            "summary": "Next.js middleware auth bypass",
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                            "cvss_score": 9.1,
                            "cwe_ids": ["CWE-287"],
                            "has_poc": 1,
                        },
                        "kev": {"cve_id": "CVE-2025-29927", "ransomware_use": "Unknown"},
                        "epss": {"epss": 0.9142},
                    })
                return _FakeResp({"ok": True})

            # 1. Default invocation (no --intel-mirror, no --telemetry): zero calls to Cloudflare mirror
            with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
                a_default = assess_vulnerability(
                    repo_target=tmp,
                    cwe="CWE-287",
                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    offline=True,
                )
            self.assertEqual(called_urls, [])
            self.assertEqual(a_default.cwe.cwe_id, "CWE-287")

            # 2. Explicit --intel-mirror resolves advisory + KEV + EPSS in a single edge round-trip
            with mock.patch("urllib.request.urlopen", side_effect=_fake_urlopen):
                a_mirror = assess_vulnerability(
                    repo_target=tmp,
                    cve="CVE-2025-29927",
                    intel_mirror="https://mirror.example.test",
                    use_cache=False,
                )
            self.assertTrue(any("https://mirror.example.test/api/v1/intel/CVE-2025-29927" in u for u in called_urls))
            self.assertFalse(any("/api/v1/telemetry" in u for u in called_urls))
            assert a_mirror.advisory is not None
            self.assertEqual(a_mirror.advisory.cvss_source, "delta-t-d1-mirror")
            self.assertIn("delta-t-d1-mirror", a_mirror.advisory.sources_consulted)
            self.assertTrue(a_mirror.advisory.in_kev)
            self.assertAlmostEqual(a_mirror.advisory.epss or 0.0, 0.9142, places=4)


if __name__ == "__main__":
    unittest.main()
