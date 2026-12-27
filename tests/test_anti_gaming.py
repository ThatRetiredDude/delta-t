"""Adversarial anti-gaming & mathematical invariant tests for Δt / CARVER-V/MT."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from delta_t.calculator import assess_vulnerability
from delta_t.model import compute_ooda_metrics
from delta_t.repo_intel import RepoTelemetry


class TestAntiGamingInvariants(unittest.TestCase):
    def test_private_zero_star_federal_hva_beats_500_star_meme_sandbox(self) -> None:
        hva_tel = RepoTelemetry(
            target="gov/classified-hva",
            full_name="gov/classified-hva",
            visibility="private",
            stars=0,
            forks=0,
            watchers=0,
        )
        meme_tel = RepoTelemetry(
            target="meme/funny-cli",
            full_name="meme/funny-cli",
            visibility="public",
            stars=1500,
            forks=20,
            watchers=50,
        )

        with patch("delta_t.calculator.collect_repo_telemetry", return_value=hva_tel):
            hva = assess_vulnerability(
                repo_target="gov/classified-hva",
                cwe="CWE-639",
                cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                exposure="auth-internet",
                mission_tier="hvasset",
                data_sensitivity="secrets-pii",
                offline=True,
            )

        with patch("delta_t.calculator.collect_repo_telemetry", return_value=meme_tel):
            meme = assess_vulnerability(
                repo_target="meme/funny-cli",
                cwe="CWE-639",
                cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                exposure="auth-internet",
                mission_tier="sandbox",
                offline=True,
            )

        self.assertEqual(hva.carver_v.criticality, 5)
        self.assertGreater(hva.carver_v.criticality, meme.carver_v.criticality)
        self.assertGreater(hva.carver_v.effect, meme.carver_v.effect)
        self.assertGreater(hva.carver_v.raw_total, meme.carver_v.raw_total)

    def test_decoy_files_cannot_game_mt5_or_crown_jewels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Empty workflows dir + lint-only workflow (no tests!)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "lint.yml").write_text("name: lint\njobs:\n  lint:\n    steps:\n      - run: echo ok\n")
            # Substring decoy files that previously gamed v0.1.0!
            (root / "latest.json").write_text('{"v": 1}\n')
            (root / "attestation.txt").write_text("ok\n")
            (root / "docs").mkdir()
            (root / "docs" / "waf_nginx_notes.md").write_text("# cloudflare waf nginx launchdarkly\n")
            (root / "AUTHORS.md").write_text("Alice\n")
            (root / "src").mkdir()
            (root / "src" / "keyboard.py").write_text("def press(): return 1\n")
            (root / "src" / "diameter.py").write_text("def calc(r): return r * 2\n")

            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            # Zero false-positive CI tests, zero false tests, zero false WAF, zero false crown jewels!
            self.assertFalse(res.repo.has_ci_test_execution)
            self.assertFalse(res.repo.has_automated_tests)
            self.assertEqual(res.repo.verified_guardrail_classes, set())
            self.assertEqual(res.repo.crown_jewel_markers, [])
            self.assertEqual(res.carver_v.mitigation_tempo.score, 2)
            # Local repo without GitHub remote MUST NOT default to public or 7d push!
            self.assertEqual(res.repo.visibility, "unknown")
            self.assertIsNone(res.repo.days_since_last_push)

    def test_string_literals_and_commented_configs_do_not_trigger_false_positives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scanner.py").write_text(
                'PATTERNS = ["aws_wafv2_web_acl", "FastAPI()", "stripe.", "pyjwt", "ldclient"]\n'
                "# import stripe\n"
            )
            (root / "nginx.conf").write_text("# modsecurity on;\n# limit_req_zone foo;\nserver { listen 80; }\n")

            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertEqual(res.repo.crown_jewel_markers, [])
            self.assertEqual(res.repo.verified_guardrail_classes, set())
            self.assertNotEqual(res.asset_archetype, "service")

    def test_cwe_guardrail_compatibility_prevents_waf_overcredit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("run: pytest -q\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text("def test_smoke():\n    assert 1 + 1 == 2\n")
            (root / "infra").mkdir()
            (root / "infra" / "waf.tf").write_text('resource "aws_wafv2_web_acl" "main" {}\n')

            # SQLi (CWE-89) IS edge-waf compatible -> MT:5
            sqli = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertEqual(sqli.carver_v.mitigation_tempo.score, 5)
            self.assertIn("edge-waf", sqli.carver_v.mitigation_tempo.matched_guardrails)

            # Hard-coded creds (CWE-798) is NOT edge-waf compatible -> MT:4 (no WAF boost)
            creds = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-798",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertEqual(creds.carver_v.mitigation_tempo.score, 4)
            self.assertEqual(creds.carver_v.mitigation_tempo.matched_guardrails, ())

            # Symlink race (CWE-59, code-rebuild-only) capped at MT <= 3
            sym = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-59",
                cvss="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertLessEqual(sym.carver_v.mitigation_tempo.score, 3)

    def test_numeric_cbs_preserves_dos_low_recuperability(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-400",
                cvss="7.5",
                offline=True,
            )
            # Must NOT inflate DoS Recuperability from 1 to 5!
            self.assertEqual(res.carver_v.recuperability, 1)

    def test_exposure_internet_never_promotes_local_or_physical_av(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            local = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-787",
                cvss="CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                offline=True,
            )
            self.assertLessEqual(local.carver_v.accessibility, 2)

            phys = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-787",
                cvss="CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                offline=True,
            )
            self.assertEqual(phys.carver_v.accessibility, 1)

    def test_sandbox_and_airgapped_ssvc_and_low_epss_dampening(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Sandbox CWE-78 must NEVER reach SSVC ACT
            sb = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internal",
                mission_tier="sandbox",
                offline=True,
            )
            self.assertNotEqual(sb.carver_v.ssvc_decision, "ACT")
            self.assertEqual(sb.carver_v.ssvc_decision, "TRACK")

            # Air-gapped HVA without active KEV is NOT ACT
            ag = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="airgapped",
                mission_tier="hvasset",
                epss=0.0005,
                offline=True,
            )
            self.assertNotEqual(ag.carver_v.ssvc_decision, "ACT")
            # Low EPSS dampened V from 5 -> 4
            self.assertEqual(ag.carver_v.vulnerability, 4)

            # Active KEV + Internet + HVA IS ACT
            act = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                offline=True,
            )
            self.assertEqual(act.carver_v.ssvc_decision, "ACT")

    def test_delta_t_clock_and_survival_math(self) -> None:
        # Active internet KEV (τ_A = 30m) vs MT:5 (τ_D = 15m) -> INSIDE (+15m, ρ = 2.0)
        fast = compute_ooda_metrics(
            mt_score=5,
            tau_d_minutes=15,
            accessibility=5,
            vulnerability=5,
            recognizability=5,
            in_kev=True,
            epss=0.50,
        )
        self.assertEqual(fast.status, "INSIDE")
        self.assertEqual(fast.delta_t_minutes, 15.0)
        self.assertAlmostEqual(fast.rho, 2.0, places=2)
        self.assertAlmostEqual(fast.p_exploitation_activity_14d_unmitigated or 0.0, 0.2762, places=3)
        self.assertLess(fast.p_exploitation_activity_14d_guarded or 1.0, 0.07)
        self.assertGreater(fast.modeled_14d_exposure_reduction or 0.0, 0.75)

        # Same active KEV vs MT:3 (τ_D = 48h = 2880m) -> BEHIND (-2850m, ρ = 0.01)
        slow = compute_ooda_metrics(
            mt_score=3,
            tau_d_minutes=2880,
            accessibility=5,
            vulnerability=5,
            recognizability=5,
            in_kev=True,
            epss=0.50,
        )
        self.assertEqual(slow.status, "BEHIND")
        self.assertLess(slow.delta_t_minutes, -2800)
        self.assertLess(slow.rho, 0.05)


if __name__ == "__main__":
    unittest.main()
