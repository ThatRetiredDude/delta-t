"""Unit tests for CARVER-V + Mitigation Tempo parser, repo telemetry, and automated calculator."""

from pathlib import Path
import tempfile
import unittest

from carver_v.calculator import assess_vulnerability
from carver_v.cvss import parse_cvss
from carver_v.cwe import get_cwe_profile
from carver_v.model import evaluate_manual


class TestCarverV(unittest.TestCase):
    def test_cvss31_exact_math(self) -> None:
        # Log4Shell classic 10.0 vector
        p = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(p.version, "3.1")
        self.assertEqual(p.base_score, 10.0)
        self.assertTrue(p.scope_changed)

        # Standard network SQLi 9.8
        p2 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(p2.base_score, 9.8)

    def test_cvss40_and_numeric_support(self) -> None:
        p4 = parse_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N/AU:Y")
        self.assertEqual(p4.version, "4.0")
        self.assertGreaterEqual(p4.base_score, 9.5)
        self.assertEqual(p4.automatable, "Y")

        pn = parse_cvss("8.8")
        self.assertEqual(pn.version, "numeric")
        self.assertEqual(pn.base_score, 8.8)

    def test_standalone_mt_attaches_to_any_cvss(self) -> None:
        score = evaluate_manual(c=5, a=5, r=5, v=5, e=4, rz=5, mt=5)
        combined = score.mitigation_tempo.attach_to_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertTrue(combined.endswith("/MT:5"))
        self.assertEqual(score.raw_total, 29)
        self.assertEqual(score.ssvc_decision, "ACT")

    def test_auto_assessment_on_local_repo_structure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: ci\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_auth.py").write_text("def test_ok(): pass\n")
            (root / "src" / "auth_jwt_kms.py").parent.mkdir()
            (root / "src" / "auth_jwt_kms.py").write_text("# auth & kms\n")
            (root / "nginx_waf.conf").write_text("# edge waf\n")

            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="hvasset",
                has_poc=True,
            )
            self.assertEqual(res.carver_v.criticality, 5)
            self.assertEqual(res.carver_v.accessibility, 5)
            self.assertEqual(res.carver_v.recuperability, 5)
            self.assertEqual(res.carver_v.vulnerability, 5)
            self.assertEqual(res.carver_v.mitigation_tempo.score, 5)
            self.assertEqual(res.carver_v.ssvc_decision, "ACT")
            self.assertTrue(res.standalone_cvss_with_mt.endswith("/MT:5"))

    def test_availability_dos_has_low_recuperability_vs_exfil(self) -> None:
        dos = get_cwe_profile("CWE-400")
        sqli = get_cwe_profile("CWE-89")
        self.assertLess(dos.recuperability_floor, sqli.recuperability_floor)


if __name__ == "__main__":
    unittest.main()
