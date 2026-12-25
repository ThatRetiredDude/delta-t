"""Exact CVSS v3.0, v3.1, FIRST.org v4.0 MacroVector, and CBS/MT overlay tests."""

import unittest

from delta_t.cvss import format_mt_overlay, parse_cvss, strip_mt_token


class TestCVSSVectors(unittest.TestCase):
    def test_cvss31_and_30_exact_scores(self) -> None:
        # Log4Shell 10.0
        p1 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(p1.version, "3.1")
        self.assertEqual(p1.base_score, 10.0)
        self.assertTrue(p1.scope_changed)

        # Standard network SQLi 9.8
        p2 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(p2.base_score, 9.8)

        # Authenticated RCE 8.8
        p3 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(p3.base_score, 8.8)

        # Temporal metric lowers effective score while preserving base
        p4 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C")
        self.assertEqual(p4.base_score, 9.8)
        self.assertLess(p4.effective_score, 9.8)
        self.assertEqual(p4.exploit_maturity, "U")

        # CVSS 3.0 preserved verbatim
        p30 = parse_cvss("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(p30.version, "3.0")
        self.assertEqual(p30.base_score, 9.8)
        vec, ov = format_mt_overlay(p30, 4)
        self.assertTrue(vec.startswith("CVSS:3.0/") and vec.endswith("/MT:4"))
        self.assertEqual(vec, ov)

    def test_cvss40_official_first_macrovector_scores(self) -> None:
        # Official FIRST.org CVSS v4.0 reference vectors
        cases = [
            # Full Vulnerable + Full Subsequent = 10.0 (MV 000100 -> 10.0)
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
            # Full Vulnerable + No Subsequent = 9.3 (v0.1.0 wrongly gave 10.0!)
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
            # High Conf only, Network, No Auth = 8.7 (v0.1.0 wrongly gave 7.5!)
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 8.7),
            # Classic Reflected XSS (UI:P = 5.3, UI:A = 5.1)
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1),
            # Local, High Complexity, High Impact on Vuln only = 7.5
            ("CVSS:4.0/AV:L/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.5),
            # Local, Preconditions (AT:P), Low Privs = 7.3
            ("CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3),
            # Zero impact = 0.0
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
        ]
        for vec, expected in cases:
            parsed = parse_cvss(vec)
            self.assertEqual(parsed.version, "4.0")
            self.assertEqual(parsed.base_score, expected, f"Mismatch for {vec}: got {parsed.base_score}")

    def test_cvss40_threat_and_supplemental_metrics(self) -> None:
        vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/AU:Y/R:I/S:P/RE:H"
        p = parse_cvss(vec)
        self.assertEqual(p.base_score, 9.3)
        self.assertLess(p.effective_score, 9.3)  # E:U reduces CVSS-BT score
        self.assertEqual(p.exploit_maturity, "U")
        self.assertEqual(p.automatable, "Y")
        self.assertEqual(p.recovery, "I")
        self.assertTrue(p.safety_impact)
        self.assertEqual(p.response_effort, "H")
        # Low subsequent impact does not flip scope_changed
        xss = parse_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N")
        self.assertTrue(xss.subsequent_any)
        self.assertFalse(xss.subsequent_high)
        self.assertFalse(xss.scope_changed)

    def test_numeric_cbs_modes_and_no_metric_fabrication(self) -> None:
        p = parse_cvss("8.8")
        self.assertEqual(p.version, "numeric")
        self.assertEqual(p.base_score, 8.8)
        self.assertFalse(p.metrics_known)
        self.assertIsNone(p.conf_impact)
        self.assertIsNone(p.attack_vector)

        # Hybrid (default): strict vector is None, overlay is CBS:8.8/MT:4
        vec_h, ov_h = format_mt_overlay(p, 4, mode="hybrid")
        self.assertIsNone(vec_h)
        self.assertEqual(ov_h, "CBS:8.8/MT:4")

        # Prefix: both are CBS:8.8/MT:4
        vec_p, ov_p = format_mt_overlay(p, 4, mode="prefix")
        self.assertEqual(vec_p, "CBS:8.8/MT:4")
        self.assertEqual(ov_p, "CBS:8.8/MT:4")

        # Compat: configurable version (3.0 / 3.1 / 4.0)
        vec_c4, ov_c4 = format_mt_overlay(p, 4, mode="compat", compat_cvss_version="4.0")
        self.assertEqual(vec_c4, "CVSS:4.0/CBS:8.8/MT:4")
        self.assertEqual(ov_c4, "CVSS:4.0/CBS:8.8/MT:4")

    def test_mt_idempotency_and_malformed_rejection(self) -> None:
        vec_with_mt = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MT:2"
        clean, existing = strip_mt_token(vec_with_mt)
        self.assertEqual(existing, 2)
        self.assertFalse(clean.endswith("/MT:2"))

        p = parse_cvss(vec_with_mt)
        self.assertEqual(p.existing_mt, 2)
        new_vec, _ = format_mt_overlay(p, 5)
        self.assertEqual(new_vec.count("/MT:"), 1)
        self.assertTrue(new_vec.endswith("/MT:5"))

        for bad in ("", "garbage", "11.2", "-1.0", "CVSS:3.1/AV:N/AC:L", "CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad!r}"):
                parse_cvss(bad)


if __name__ == "__main__":
    unittest.main()
