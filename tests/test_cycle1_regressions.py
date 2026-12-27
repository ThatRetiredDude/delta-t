"""Comprehensive Cycle 1 regression suite covering all red-team (RT-01..RT-16) and spec-audit (SA-01..SA-13) findings."""

from __future__ import annotations

import base64
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from delta_t import __version__
from delta_t.calculator import assess_vulnerability
from delta_t.cli import main as cli_main
from delta_t.code_inspector import (
    inspect_local_codebase,
    inspect_remote_tree_paths,
    inspect_workflow_content,
    normalize_remote_subpath,
)
from delta_t.cvss import format_mt_overlay, parse_cvss
from delta_t.cwe import get_cwe_profile
from delta_t.intel import _is_poc_url, _write_cache, enrich_advisory
from delta_t.model import (
    CISA_SSVC_TABLE,
    SSVCInputs,
    compute_ooda_metrics,
    evaluate_manual,
    format_duration,
    format_duration_signed,
)
from delta_t.repo_intel import RepoTelemetry, collect_repo_telemetry
from delta_t.sarif import assessment_to_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestSpecAuditRegressions(unittest.TestCase):
    """Regressions for SA-01 through SA-13."""

    def test_sa01_exhaustive_36_row_official_cisa_ssvc_table(self) -> None:
        # Official CISA SSVC Coordinator/Federal Decision Tree (cisa_coordinator_2_0_3)
        expected = {
            # none
            ("none", "no", "partial", "low"): "TRACK",
            ("none", "no", "partial", "medium"): "TRACK",
            ("none", "no", "partial", "high"): "TRACK",
            ("none", "no", "total", "low"): "TRACK",
            ("none", "no", "total", "medium"): "TRACK",
            ("none", "no", "total", "high"): "TRACK*",
            ("none", "yes", "partial", "low"): "TRACK",
            ("none", "yes", "partial", "medium"): "TRACK",
            ("none", "yes", "partial", "high"): "ATTEND",
            ("none", "yes", "total", "low"): "TRACK",
            ("none", "yes", "total", "medium"): "TRACK",
            ("none", "yes", "total", "high"): "ATTEND",
            # poc
            ("poc", "no", "partial", "low"): "TRACK",
            ("poc", "no", "partial", "medium"): "TRACK",
            ("poc", "no", "partial", "high"): "TRACK*",
            ("poc", "no", "total", "low"): "TRACK",
            ("poc", "no", "total", "medium"): "TRACK*",
            ("poc", "no", "total", "high"): "ATTEND",
            ("poc", "yes", "partial", "low"): "TRACK",
            ("poc", "yes", "partial", "medium"): "TRACK",
            ("poc", "yes", "partial", "high"): "ATTEND",
            ("poc", "yes", "total", "low"): "TRACK",
            ("poc", "yes", "total", "medium"): "TRACK*",
            ("poc", "yes", "total", "high"): "ATTEND",
            # active
            ("active", "no", "partial", "low"): "TRACK",
            ("active", "no", "partial", "medium"): "TRACK",
            ("active", "no", "partial", "high"): "ATTEND",
            ("active", "no", "total", "low"): "TRACK",
            ("active", "no", "total", "medium"): "ATTEND",
            ("active", "no", "total", "high"): "ACT",
            ("active", "yes", "partial", "low"): "ATTEND",
            ("active", "yes", "partial", "medium"): "ATTEND",
            ("active", "yes", "partial", "high"): "ACT",
            ("active", "yes", "total", "low"): "ATTEND",
            ("active", "yes", "total", "medium"): "ACT",
            ("active", "yes", "total", "high"): "ACT",
        }
        self.assertEqual(len(expected), 36)
        self.assertEqual(len(CISA_SSVC_TABLE), 36)
        for (exp, auto, tech, miss), want in expected.items():
            got = SSVCInputs(exp, auto, tech, miss).evaluate()
            self.assertEqual(got, want, f"SSVC mismatch for {(exp, auto, tech, miss)}: got {got}, want {want}")

        with self.assertRaises(ValueError):
            SSVCInputs("bogus", "yes", "total", "high").evaluate()

    def test_sa02_cvss30_and_31_environmental_math(self) -> None:
        # Modified AV/AC/C/I/A + CR lowers effective score sharply while preserving Base=9.8
        p1 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:P/MAC:H/MC:L/MI:N/MA:N/CR:L")
        self.assertEqual(p1.base_score, 9.8)
        self.assertEqual(p1.effective_score, 1.3)

        # Modified CIA all N -> MISS=0 -> Environmental score = 0.0 even with E:P
        p2 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/MAV:P/MC:N/MI:N/MA:N")
        self.assertEqual(p2.base_score, 9.8)
        self.assertEqual(p2.effective_score, 0.0)

        # Base CIA=N (base=0.0) elevated by MC:H -> effective > 0.0
        p3 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N/MC:H")
        self.assertEqual(p3.base_score, 0.0)
        self.assertGreater(p3.effective_score, 7.0)

        # Version-specific ModifiedImpact formula divergence (^15 in v3.0 vs 0.9731/^13 in v3.1)
        p30 = parse_cvss("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H/MS:C/CR:H/IR:H/AR:H")
        p31 = parse_cvss("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H/MS:C/CR:H/IR:H/AR:H")
        self.assertEqual(p30.effective_score, 7.2)
        self.assertEqual(p31.effective_score, 7.3)

    def test_sa03_cvss40_exact_decimal_half_up_ties(self) -> None:
        # Known IEEE-754 float-tie reproducer: exact 8.55 MUST round half-up to 8.6 (not 8.5)
        p = parse_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H")
        self.assertEqual(p.macro_vector, "101100")
        self.assertEqual(p.base_score, 8.6)
        self.assertEqual(p.effective_score, 8.6)

    def test_sa04_and_sa09_action_and_ci_workflow_security(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        run_action = REPO_ROOT / "scripts" / "run_action.py"
        run_action_text = run_action.read_text(encoding="utf-8")
        self.assertIn("RUNNER_TEMP", action_text)
        self.assertIn("RUNNER_TEMP", run_action_text)
        self.assertIn("EOF_{uuid.uuid4().hex}", run_action_text)
        self.assertIn('python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"', action_text)
        self.assertIn("!cancelled()", action_text)
        self.assertIn("--paginate", action_text)
        self.assertIn('(.body // \\"\\")', action_text)
        self.assertIn("cvss-version:", action_text)
        self.assertIn("epss:", action_text)
        self.assertIn("kev-file:", action_text)

        # Verify CI workflow does not directly interpolate ${{ inputs.* }} into bash run:
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("INPUT_CWE:", ci_text)
        self.assertIn("INPUT_CVSS:", ci_text)
        self.assertNotIn('--cwe "${{', ci_text)
        self.assertNotIn('--cvss "${{', ci_text)

        # Execute the isolated action runner to verify fail-closed fail-on-ssvc & heredoc GITHUB_OUTPUT
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gh_out = tmp_path / "gh_output.txt"
            runner_temp = tmp_path / "runner_temp"
            env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_OUTPUT": str(gh_out),
                "INPUT_TARGET_REPO": tmp,
                "INPUT_CWE": "CWE-89",
                "INPUT_CVSS": "8.8",
                "INPUT_OFFLINE": "true",
                "INPUT_MT_ONLY": "true",
                "INPUT_MT_OVERLAY_MODE": "compat",
                "INPUT_CVSS_VERSION": "4.0",
                "INPUT_SARIF_FILE": "",
                "INPUT_FAIL_ON_SSVC": "BOGUS_LEVEL",
            }
            # Invalid fail-on-ssvc MUST fail closed with exit 1
            proc_bad = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc_bad.returncode, 1)
            self.assertIn("Invalid fail-on-ssvc", proc_bad.stdout)

            # Valid run with lowercase fail-on-ssvc="track" normalizes and triggers exit 2, writes to RUNNER_TEMP, trims JSON on mt-only
            env["INPUT_FAIL_ON_SSVC"] = "track"
            proc_ok = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc_ok.returncode, 2)
            out_txt = gh_out.read_text(encoding="utf-8")
            self.assertRegex(out_txt, r"mt_overlay<<EOF_[0-9a-f]{32}\nCVSS:4\.0/CBS:8\.8/MT:\d\nEOF_[0-9a-f]{32}")
            report = json.loads((runner_temp / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertNotIn("carver_v", report)
            self.assertTrue((runner_temp / "delta-t-summary.md").is_file())
            self.assertFalse((tmp_path / "delta-t-report.json").exists())

    def test_sa05_sarif_rule_name_tags_uri_and_fingerprints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Empty repo -> no concrete file -> region omitted
            res_empty = assess_vulnerability(
                repo_target=str(root),
                cwe=None,
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            sarif_empty = assessment_to_sarif(res_empty)
            rule_empty = sarif_empty["runs"][0]["tool"]["driver"]["rules"][0]
            result_empty = sarif_empty["runs"][0]["results"][0]
            self.assertEqual(sarif_empty["runs"][0]["tool"]["driver"]["version"], __version__)
            self.assertRegex(rule_empty["name"], r"^[A-Za-z0-9_]+$")
            self.assertNotIn("external/cwe/cwe-unknown", rule_empty["properties"]["tags"])
            self.assertEqual(result_empty["ruleIndex"], 0)
            self.assertIn("primaryLocationLineHash", result_empty["partialFingerprints"])
            self.assertNotIn("region", result_empty["locations"][0]["physicalLocation"])

            # Repo with real file & multi-CWE + TRACK* decision
            (root / "src").mkdir()
            (root / "src" / "app file.py").write_text("import jwt\ndef verify(t): return jwt.decode(t)\n")
            res_real = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-917,CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                mission_tier="hvasset",
                epss=0.05,
                offline=True,
            )
            sarif_real = assessment_to_sarif(res_real)
            rule = sarif_real["runs"][0]["tool"]["driver"]["rules"][0]
            tags = rule["properties"]["tags"]
            self.assertRegex(rule["name"], r"^[A-Za-z0-9_]+$")
            self.assertIn("external/cwe/cwe-917", tags)
            self.assertIn("external/cwe/cwe-89", tags)
            for t in tags:
                self.assertNotIn("*", t)
            phys = sarif_real["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            self.assertEqual(phys["artifactLocation"]["uri"], "src/app%20file.py")
            self.assertEqual(phys["region"]["startLine"], 1)

    def test_sa06_and_rt04_manual_json_schema_envelope_and_epss_validation(self) -> None:
        schema = json.loads((REPO_ROOT / "schemas" / "carver-v-1.0.schema.json").read_text(encoding="utf-8"))
        # Tighten macro_vector regex check
        mv_pat = schema["properties"]["inputs"]["properties"]["cvss"]["properties"]["macro_vector"]["pattern"]
        self.assertEqual(mv_pat, "^[0-2][01][0-2][0-2][0-2][01]$")
        self.assertIn("pattern", schema["properties"]["standalone_mitigation_tempo"]["properties"]["cvss_plus_mt_vector"])
        self.assertGreaterEqual(
            len(schema["properties"]["inputs"]["properties"]["extra_factors"]["properties"]),
            12,
        )

        # manual --json conforms to schema envelope
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["manual", "-C", "5", "-A", "5", "-R", "5", "-V", "5", "-E", "5", "-Rz", "5", "-MT", "5", "--epss", "1.0", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        for req in schema["required"]:
            self.assertIn(req, payload)
        self.assertEqual(payload["schema_version"], "carver-v/1.1-draft")
        self.assertEqual(payload["tool"]["version"], __version__)
        self.assertIsNone(payload["delta_t"]["survival"]["lambda_per_day"])
        self.assertEqual(payload["delta_t"]["survival"]["p_exploitation_activity_14d_unmitigated"], 1.0)
        self.assertEqual(payload["delta_t"]["survival"]["modeled_14d_exposure_reduction"], 0.0)

        # Invalid --epss values cleanly exit 1 (never emit NaN JSON!)
        for bad_epss in ("nan", "inf", "-inf", "-0.5", "1.5"):
            err_buf = io.StringIO()
            out_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc_bad = cli_main([
                    "manual", "-C", "5", "-A", "5", "-R", "5", "-V", "5", "-E", "5", "-Rz", "5", "-MT", "5",
                    f"--epss={bad_epss}", "--json",
                ])
            self.assertEqual(rc_bad, 1, f"Expected exit 1 for --epss={bad_epss}")
            self.assertEqual(out_buf.getvalue(), "")

        with self.assertRaises(ValueError):
            compute_ooda_metrics(mt_score=3, tau_d_minutes=2880, accessibility=5, vulnerability=5, recognizability=5, epss=float("nan"))

    def test_sa07_and_rt15_cvss_parser_edge_cases_and_cbs_roundtrip(self) -> None:
        # Round-trip compat CBS vectors
        for ver in ("3.0", "3.1", "4.0"):
            p = parse_cvss(f"CVSS:{ver}/CBS:8.8/MT:4")
            self.assertEqual(p.version, "numeric")
            self.assertEqual(p.base_score, 8.8)
            self.assertEqual(p.existing_mt, 4)
            self.assertFalse(p.metrics_known)
            vec, ov = format_mt_overlay(p, 4, mode="compat", compat_cvss_version=ver)
            self.assertEqual(vec, f"CVSS:{ver}/CBS:8.8/MT:4")
            self.assertEqual(ov, vec)

        # Preserve Title Case for CVSS 4.0 U:
        for u_val in ("Clear", "Green", "Amber", "Red"):
            p = parse_cvss(f"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:{u_val.lower()}")
            self.assertEqual(p.metrics["U"], u_val)
            self.assertIn(f"/U:{u_val}", p.canonical_vector)

        # Reject misplaced CVSS:, duplicate CVSS:, empty // segments, duplicate /MT:
        bad_vectors = [
            "AV:N/CVSS:3.1/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N//AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:2/MT:5",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:9",
            "/CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ]
        for bad in bad_vectors:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad!r}"):
                parse_cvss(bad)

    def test_sa08_and_rt14_ooda_and_survival_boundaries(self) -> None:
        # EPSS == 1.0 analytic handling
        m1 = compute_ooda_metrics(mt_score=5, tau_d_minutes=15, accessibility=5, vulnerability=5, recognizability=5, epss=1.0)
        self.assertIsNone(m1.lambda_per_day)
        self.assertEqual(m1.p_exploitation_activity_14d_unmitigated, 1.0)
        self.assertEqual(m1.p_exploitation_activity_pre_guardrail, 1.0)
        self.assertEqual(m1.p_exploitation_activity_14d_guarded, 1.0)
        self.assertEqual(m1.modeled_14d_exposure_reduction, 0.0)

        # MT=1 (tau_d=30d > 14d): pre-guardrail MUST NOT exceed unmitigated 14d prior
        m2 = compute_ooda_metrics(mt_score=1, tau_d_minutes=None, accessibility=5, vulnerability=5, recognizability=5, epss=0.50)
        self.assertAlmostEqual(m2.p_exploitation_activity_pre_guardrail, m2.p_exploitation_activity_14d_unmitigated, places=6)
        self.assertEqual(m2.modeled_14d_exposure_reduction, 0.0)

        # Sub-minute tau_d computes exact rho = tau_a / tau_d (not clamped to 1.0)
        m3 = compute_ooda_metrics(mt_score=5, tau_d_minutes=0.5, accessibility=5, vulnerability=5, recognizability=5, in_kev=True)
        self.assertAlmostEqual(m3.rho, 30.0 / 0.5, places=3)

        with self.assertRaises(ValueError):
            compute_ooda_metrics(mt_score=5, tau_d_minutes=0.0, accessibility=5, vulnerability=5, recognizability=5)

    def test_sa10_and_rt05_rebuild_and_memory_safety_mt_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("jobs:\n  t:\n    steps:\n      - run: pytest\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_ok.py").write_text("def test_real():\n    assert 1 == 1\n")
            (root / "src").mkdir()
            (root / "src" / "ui.py").write_text("import ldclient\nFLAG = ldclient.get().variation('ui', {}, False)\n")

            # RT-05: CWE-787 memory-safety capped at MT <= 3 despite unrelated ldclient in src/ui.py
            mem = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-787",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertLessEqual(mem.carver_v.mitigation_tempo.score, 3)

            # Explicit operator --waf override lifts the memory-safety cap
            mem_waf = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-787",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                has_waf_or_flag=True,
                offline=True,
            )
            self.assertGreaterEqual(mem_waf.carver_v.mitigation_tempo.score, 4)

            # SA-10: Mixed rebuild CWEs (CWE-295, CWE-476) with zero matched guardrails cap at MT <= 3
            for cid in ("CWE-295", "CWE-476"):
                res = assess_vulnerability(
                    repo_target=str(root),
                    cwe=cid,
                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    offline=True,
                )
                self.assertEqual(res.carver_v.mitigation_tempo.matched_guardrails, ())
                self.assertLessEqual(res.carver_v.mitigation_tempo.score, 3, f"{cid} should cap MT<=3 without guards")

    def test_sa11_evaluate_manual_alignment_and_no_implicit_kev_jump(self) -> None:
        # tech="total" requires r>=5 or (e>=5 and r>=4) -> r=4, e=4 MUST be partial
        s_partial = evaluate_manual(c=3, a=3, r=4, v=3, e=4, rz=3, mt=3)
        self.assertEqual(s_partial.ssvc_inputs.technical_impact, "partial")

        s_total = evaluate_manual(c=3, a=3, r=4, v=3, e=5, rz=3, mt=3)
        self.assertEqual(s_total.ssvc_inputs.technical_impact, "total")

        # Adding epss=0.05 MUST NOT cause an implicit in_kev True->False jump in tau_a
        s_no_epss = evaluate_manual(c=5, a=5, r=5, v=5, e=5, rz=5, mt=5)
        s_with_epss = evaluate_manual(c=5, a=5, r=5, v=5, e=5, rz=5, mt=5, epss=0.05)
        self.assertEqual(s_no_epss.ooda.tau_a_minutes, s_with_epss.ooda.tau_a_minutes)
        self.assertEqual(s_no_epss.ooda.tau_a_minutes, 60.0)

    def test_sa12_format_duration_rounding_boundaries(self) -> None:
        self.assertEqual(format_duration(59.6), "1h")
        self.assertEqual(format_duration(119.9), "2h")
        self.assertEqual(format_duration(2879), "2d")
        self.assertEqual(format_duration_signed(-43140), "-30d")
        self.assertEqual(format_duration(90), "1.5h")
        self.assertEqual(format_duration(0), "0m")

    def test_sa13_attend_mt1_sla_respects_architectural_redesign(self) -> None:
        # (none, yes, total, high) -> ATTEND with MT:1
        s_att = evaluate_manual(c=5, a=5, r=5, v=4, e=5, rz=5, mt=1, epss=0.05)
        self.assertEqual(s_att.ssvc_decision, "ATTEND")
        self.assertIn(">30d", s_att.bod_22_01_sla)
        self.assertNotIn("Full Fix < 14d", s_att.bod_22_01_sla)


class TestRedTeamRegressions(unittest.TestCase):
    """Regressions for RT-01 through RT-16."""

    def test_rt01_anti_gaming_bypass_blocked_across_languages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Commented & echoed pytest in workflow YAML
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: pytest\njobs:\n  lint:\n    steps:\n      # pytest\n      - run: echo \"pytest\"\n"
                "      - run: |\n          # cargo test\n          echo 'npm test'\n"
            )
            # Stub / commented tests across Python, JS, Go, Rust
            (root / "tests").mkdir()
            (root / "tests" / "test_placeholder.py").write_text(
                "def test_pass():\n    pass\n\ndef test_ellipsis():\n    ...\n\ndef test_doc():\n    '''only doc'''\n"
            )
            (root / "tests" / "app.test.js").write_text("// describe('x', () => { expect(1).toBe(1); })\ntest('empty', () => {})\n")
            (root / "tests" / "app_test.go").write_text("// func TestFake(t *testing.T) { t.Log(1) }\nfunc TestEmpty(t *testing.T) {}\n")
            (root / "tests" / "lib_test.rs").write_text("// #[test]\n// fn fake() { assert!(true); }\n#[test]\nfn empty() {}\n")

            # Dead-branch imports, block comments, and string-literal guardrails across languages
            (root / "src").mkdir()
            (root / "src" / "dead.py").write_text(
                "from typing import TYPE_CHECKING\nif False:\n    import ldclient\nif 0:\n    import slowapi\n"
                "if TYPE_CHECKING:\n    import stripe\n"
            )
            (root / "src" / "fake.js").write_text(
                '/* launchdarkly aws_wafv2_web_acl */\nconst s = "ldclient express-rate-limit";\n// app.use()\n'
            )
            (root / "src" / "fake.go").write_text('/* launchdarkly */\nvar x = "http.HandlerFunc"\n')
            (root / "src" / "fake.rs").write_text('/* tower_governor */\nconst X: &str = "sqlx::query";\n')
            (root / "infra.tf").write_text('/* aws_wafv2_web_acl */\ndescription = "aws_wafv2_web_acl aws_iam_policy"\n')
            (root / "config.yaml").write_text('# kind: EnvoyFilter\ndescription: "aws_wafv2_web_acl limit_req_zone"\n')

            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertFalse(res.repo.has_ci_test_execution)
            self.assertFalse(res.repo.has_automated_tests)
            self.assertEqual(res.repo.verified_guardrail_classes, set())
            self.assertEqual(res.carver_v.mitigation_tempo.score, 2)

    def test_rt02_crown_jewel_poisoning_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # (a) Comments & descriptive strings
            (root / "src").mkdir()
            (root / "src" / "notes.js").write_text('/* stripe. pyjwt aws_kms_key */\nconst msg = "fedramp hipaa";\n')
            (root / "src" / "notes.go").write_text('/* stripe. pyjwt */\nvar note = "aws_iam_role";\n')
            (root / "src" / "notes.rs").write_text('/* aws_kms_key */\nconst NOTE: &str = "fisma";\n')
            (root / "meta.yaml").write_text('description: "no fisma aws_kms_key stripe. pyjwt"\n')
            (root / "vars.tf").write_text('description = "no fisma aws_kms_key"\n')
            # (b) Benign everyday filenames
            (root / "src" / "secret_santa.py").write_text("def match(names): return list(zip(names, names[1:]))\n")
            (root / "src" / "login_copy.ts").write_text('export const title = "Welcome";\n')
            (root / "src" / "session_timer.go").write_text("package main\nfunc tick(n int) int { return n + 1 }\n")
            (root / "src" / "cluster_kmeans.rs").write_text("pub fn kmeans(k: usize) -> usize { k }\n")
            (root / "src" / "vault_animation.js").write_text("export function animate(t) { return t * 2; }\n")
            (root / "src" / "invoice_template.py").write_text('def render(): return "<h1>Receipt</h1>"\n')
            # (c) Workflow echoing aws_iam_role
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("jobs:\n  x:\n    steps:\n      - run: echo aws_iam_role\n")

            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertEqual(res.repo.crown_jewel_markers, [])
            self.assertEqual(res.carver_v.criticality, 2)

    def test_rt03_exposure_internet_preserves_cvss_pr_ui_and_prl_uip_calibration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # PR:H + UI:R -> A=3 even under --exposure internet (Automatable=no)
            res_auto = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-79",
                cvss="CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N",
                exposure="auto",
                offline=True,
            )
            res_inet = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-79",
                cvss="CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N",
                exposure="internet",
                offline=True,
            )
            self.assertEqual(res_auto.carver_v.accessibility, 3)
            self.assertEqual(res_inet.carver_v.accessibility, 3)
            self.assertEqual(res_inet.carver_v.ssvc_inputs.automatable, "no")

            # CVSS 4.0 PR:L + UI:P applies single -1 (A=4, not double-penalized to 3)
            res_v4 = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-79",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
                exposure="internet",
                offline=True,
            )
            self.assertEqual(res_v4.carver_v.accessibility, 4)

    def test_rt06_symlink_escape_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as outside_tmp, tempfile.TemporaryDirectory() as repo_tmp:
            outside = Path(outside_tmp) / "outside_secret.py"
            outside.write_text("import jwt\nimport stripe\n")
            repo = Path(repo_tmp)
            svc = repo / "services" / "static_site"
            svc.mkdir(parents=True)
            (svc / "index.py").write_text("def hello(): return 'ok'\n")
            link = svc / "link.py"
            link.symlink_to(outside)

            insp = inspect_local_codebase(repo, subpath="services/static_site")
            self.assertEqual(insp.crown_jewel_markers, [])
            self.assertEqual(insp.files_scanned, 1)

    def test_rt07_cvss31_sc_minor_xss_open_redirect_stays_partial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v3_xss = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-79",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                offline=True,
            )
            v4_xss = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-79",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N",
                offline=True,
            )
            self.assertLessEqual(v3_xss.carver_v.effect, 4)
            self.assertEqual(v3_xss.carver_v.ssvc_inputs.technical_impact, "partial")
            self.assertEqual(v3_xss.carver_v.ssvc_inputs.technical_impact, v4_xss.carver_v.ssvc_inputs.technical_impact)

            # High-impact S:C (Log4Shell C:H/I:H) STILL sets E=5 & total
            v3_rce = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-917",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                offline=True,
            )
            self.assertEqual(v3_rce.carver_v.effect, 5)
            self.assertEqual(v3_rce.carver_v.ssvc_inputs.technical_impact, "total")

    def test_rt08_and_rt15_remote_workflow_prioritization_and_commands(self) -> None:
        # Recognize make check, mvnw verify, reusable test workflows
        self.assertIsNotNone(inspect_workflow_content("jobs:\n  b:\n    steps:\n      - run: make check\n")[0])
        self.assertIsNotNone(inspect_workflow_content("jobs:\n  b:\n    steps:\n      - run: ./mvnw verify\n")[0])
        self.assertIsNotNone(
            inspect_workflow_content("jobs:\n  b:\n    uses: apache/logging-parent/.github/workflows/build-reusable.yaml@main\n")[0]
        )

        # Remote repo with 8 workflows where `run-tests.yml` is #7 alphabetically
        wf_names = [
            ".github/workflows/aaa-docs.yml",
            ".github/workflows/bbb-lint.yml",
            ".github/workflows/ccc-stale.yml",
            ".github/workflows/ddd-label.yml",
            ".github/workflows/eee-mirror.yml",
            ".github/workflows/fff-pages.yml",
            ".github/workflows/run-tests.yml",
            ".github/workflows/zzz-notify.yml",
        ]
        seen_use_cache = []

        def _fake_gh(endpoint, **kwargs):
            seen_use_cache.append((endpoint, kwargs.get("use_cache")))
            if endpoint == "repos/org/lib":
                return {"full_name": "org/lib", "private": False, "stargazers_count": 10, "forks_count": 2, "subscribers_count": 1}
            if endpoint.startswith("repos/org/lib/releases"):
                return []
            if endpoint.startswith("repos/org/lib/git/trees/HEAD"):
                return {"truncated": False, "tree": [{"path": p} for p in wf_names] + [{"path": "pyproject.toml"}, {"path": "tests/test_x.py"}]}
            if endpoint == "repos/org/lib/contents/.github/workflows/run-tests.yml":
                return {"content": base64.b64encode(b"jobs:\n  t:\n    steps:\n      - run: pytest\n").decode()}
            if endpoint == "repos/org/lib/contents/pyproject.toml":
                return {"content": base64.b64encode(b'[project]\nname = "demo-pkg"\n').decode()}
            return {"content": base64.b64encode(b"jobs:\n  l:\n    steps:\n      - run: echo ok\n").decode()}

        with patch("delta_t.repo_intel._gh_api_get", side_effect=_fake_gh), patch(
            "delta_t.repo_intel.fetch_registry_downloads", return_value=None
        ):
            tel = collect_repo_telemetry("org/lib", use_cache=False)

        self.assertTrue(tel.has_ci_test_execution)
        # RT-11: root pyproject.toml fetched remotely without --cve
        self.assertIn(("pypi", "demo-pkg"), tel.inspection.detected_packages)
        # RT-15: use_cache=False passed through to workflow fetches
        wf_calls = [uc for ep, uc in seen_use_cache if "/contents/.github/workflows/" in ep]
        self.assertTrue(wf_calls and all(uc is False for uc in wf_calls))

    def test_rt09_remote_tree_hygiene(self) -> None:
        paths = [
            "package.json",
            "src/index.ts",
            "tests/unit.test.ts",
            "tests/fixtures/nginx.conf",
            "turbopack-tests/node_modules/@ai-sdk/gateway/index.js",
            "examples/with-stripe/Dockerfile",
            "examples/with-nginx/nginx.conf",
            "bench/auth_bench.js",
            "evals/kms_eval.ts",
            "errors/jwt-error.mdx",
            ".github/workflows/ci.yml",
        ]
        insp = inspect_remote_tree_paths(paths)
        self.assertEqual(insp.detected_archetype, "library")
        self.assertEqual(insp.verified_guardrail_classes, set())
        self.assertEqual(insp.crown_jewel_markers, [])
        self.assertTrue(insp.has_verified_tests)

    def test_rt10_unverified_meme_library_capped_below_federal_hva(self) -> None:
        hva_tel = RepoTelemetry(target="gov/hva", full_name="gov/hva", visibility="private", stars=0, forks=0, watchers=0)
        meme_tel = RepoTelemetry(target="meme/lib", full_name="meme/lib", visibility="public", stars=5000, forks=500, watchers=200)
        meme_tel.inspection.detected_archetype = "library"

        with patch("delta_t.calculator.collect_repo_telemetry", return_value=hva_tel):
            hva = assess_vulnerability(
                repo_target="gov/hva",
                cwe="CWE-639",
                cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                mission_tier="hvasset",
                data_sensitivity="standard",
                epss=0.05,
                offline=True,
            )
        with patch("delta_t.calculator.collect_repo_telemetry", return_value=meme_tel):
            meme = assess_vulnerability(
                repo_target="meme/lib",
                cwe="CWE-639",
                cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                mission_tier="auto",
                epss=0.05,
                offline=True,
            )
        self.assertLessEqual(meme.carver_v.effect, 4)
        self.assertEqual(hva.carver_v.effect, 5)
        self.assertGreater(hva.carver_v.criticality, meme.carver_v.criticality)
        self.assertGreater(hva.carver_v.raw_total, meme.carver_v.raw_total)

    def test_rt12_multi_cwe_prefers_cataloged_profile(self) -> None:
        prof = get_cwe_profile(["CWE-601", "CWE-1286"])
        self.assertEqual(prof.cwe_id, "CWE-601")
        self.assertEqual(prof.recuperability_floor, 2)
        self.assertEqual(prof.effect_floor, 2)
        self.assertEqual(prof.member_cwes, ("CWE-601", "CWE-1286"))

    def test_rt13_poc_url_pattern_precision(self) -> None:
        self.assertFalse(_is_poc_url("https://www.cisa.gov/known-exploited-vulnerabilities-catalog?cve=CVE-2025-29927"))
        self.assertFalse(_is_poc_url("https://github.com/org/epoch-clock/issues/12"))
        self.assertFalse(_is_poc_url("https://example.com/why-this-is-not-exploitable"))
        self.assertFalse(_is_poc_url("https://example.com/unexploitable-bug"))
        self.assertTrue(_is_poc_url("https://exploit-db.com/exploits/51234"))
        self.assertTrue(_is_poc_url("https://github.com/researcher/CVE-2025-1234-poc"))
        self.assertTrue(_is_poc_url("https://github.com/researcher/cve-exploit/blob/main/run.py"))

    def test_rt15_offline_no_cache_does_not_misreport_kev_consulted(self) -> None:
        with tempfile.TemporaryDirectory() as cache_dir:
            with patch.dict(os.environ, {"DELTA_T_CACHE_DIR": cache_dir}):
                _write_cache("cisa_kev_catalog", {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]})
                intel = enrich_advisory(cve="CVE-2021-44228", offline=True, use_cache=False)
                self.assertFalse(intel.in_kev)
                self.assertNotIn("cisa-kev", intel.sources_consulted)

    def test_rt16_path_and_repo_ux_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f = root / "index.js"
            f.write_text("console.log(1);\n")
            # Reject file --path
            with self.assertRaises(ValueError):
                inspect_local_codebase(root, subpath="index.js")
            # Reject file --repo
            with self.assertRaises(ValueError):
                collect_repo_telemetry(str(f), offline=True)
            # Empty subdir warns on 0 files matched
            empty_dir = root / "empty_svc"
            empty_dir.mkdir()
            tel_empty = collect_repo_telemetry(str(root), subpath="empty_svc", offline=True)
            self.assertTrue(any("matched 0 scannable files" in n for n in tel_empty.notes))

        # Normalize ./ in remote --path
        self.assertEqual(normalize_remote_subpath("./services/payments/"), "services/payments")
        insp = inspect_remote_tree_paths(["services/payments/stripe_client.py"], subpath="./services/payments")
        self.assertEqual(insp.files_scanned, 1)
        self.assertEqual(insp.scoped_path, "services/payments")

        # Reject clearly local nonexistent paths
        for bad_local in ("/tmp/definitely_nonexistent_carver_v_repo_xyz", "./nonexistent_dir_xyz", "../nonexistent_dir_xyz"):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad_local!r}"):
                collect_repo_telemetry(bad_local, offline=True)


if __name__ == "__main__":
    unittest.main()
