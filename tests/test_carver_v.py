"""Core smoke tests verifying delta-t & legacy carver_v compatibility end-to-end."""

from pathlib import Path
import tempfile
import unittest

from delta_t import assess_vulnerability, evaluate_manual, get_cwe_profile, parse_cvss


class TestDeltaTSmoke(unittest.TestCase):
    def test_manual_and_mt_attach(self) -> None:
        score = evaluate_manual(c=5, a=5, r=5, v=5, e=4, rz=5, mt=5)
        combined = score.mitigation_tempo.attach_to_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertTrue(combined.endswith("/MT:5"))
        self.assertEqual(score.raw_total, 29)
        self.assertEqual(score.ssvc_decision, "ACT")

    def test_auto_assessment_on_verified_local_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("name: ci\njobs:\n  test:\n    steps:\n      - run: pytest\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_auth.py").write_text("def test_ok():\n    assert len('jwt') == 3\n")
            (root / "src").mkdir()
            (root / "src" / "auth_jwt_kms.py").write_text("import jwt\ndef decode_tok(t): return jwt.decode(t, options={'verify_signature': False})\n")
            (root / "nginx.conf").write_text("modsecurity on;\nlimit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;\n")

            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                has_poc=True,
                offline=True,
            )
            self.assertEqual(res.carver_v.criticality, 5)
            self.assertEqual(res.carver_v.accessibility, 5)
            self.assertEqual(res.carver_v.recuperability, 5)
            self.assertEqual(res.carver_v.vulnerability, 5)
            self.assertEqual(res.carver_v.mitigation_tempo.score, 5)
            self.assertEqual(res.carver_v.ssvc_decision, "ACT")
            self.assertEqual(res.carver_v.ooda.status, "INSIDE")
            self.assertTrue(res.standalone_cvss_with_mt.endswith("/MT:5"))

    def test_availability_dos_has_low_recuperability_vs_exfil(self) -> None:
        dos = get_cwe_profile("CWE-400")
        sqli = get_cwe_profile("CWE-89")
        self.assertLess(dos.recuperability_floor, sqli.recuperability_floor)
        self.assertEqual(parse_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").base_score, 9.3)


if __name__ == "__main__":
    unittest.main()
