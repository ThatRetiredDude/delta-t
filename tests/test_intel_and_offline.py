"""Tests for CVE/GHSA/EPSS/KEV/Registry enrichment and strict --offline zero-network mode."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.parse

from delta_t.calculator import assess_vulnerability
from delta_t.intel import RegistryTelemetry, check_cisa_kev, enrich_advisory


class TestIntelAndOffline(unittest.TestCase):
    def test_offline_mode_makes_zero_network_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kev_path = Path(tmp) / "kev.json"
            kev_path.write_text(
                json.dumps({
                    "vulnerabilities": [
                        {
                            "cveID": "CVE-2021-44228",
                            "dateAdded": "2021-12-10",
                            "dueDate": "2021-12-24",
                            "knownRansomwareCampaignUse": "Known",
                        }
                    ]
                })
            )

            def _forbid_network(*args, **kwargs):
                raise AssertionError(f"Unexpected network call in offline mode: {args}")

            with patch("urllib.request.urlopen", side_effect=_forbid_network):
                res = assess_vulnerability(
                    repo_target=tmp,
                    cve="CVE-2021-44228",
                    cwe="CWE-917",
                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                    exposure="internet",
                    mission_tier="hvasset",
                    kev_file=str(kev_path),
                    offline=True,
                    use_cache=False,
                )

            self.assertTrue(res.extra_factors["in_kev"])
            self.assertEqual(res.carver_v.ssvc_decision, "ACT")
            self.assertIsNotNone(res.advisory)
            self.assertEqual(res.advisory.kev_ransomware, "Known")

    def test_mocked_cve_auto_enrichment_without_manual_cwe_or_cvss(self) -> None:
        fake_nvd = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2025-99999",
                        "descriptions": [{"lang": "en", "value": "Remote SQL injection in widget API."}],
                        "metrics": {
                            "cvssMetricV40": [
                                {
                                    "type": "Primary",
                                    "cvssData": {
                                        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                                        "baseScore": 9.3,
                                    },
                                }
                            ]
                        },
                        "weaknesses": [{"description": [{"value": "CWE-89"}]}],
                        "references": [{"url": "https://exploit-db.com/exploits/99999", "tags": ["Exploit"]}],
                    }
                }
            ]
        }
        fake_ghsa = [
            {
                "ghsa_id": "GHSA-1234-5678-9abc",
                "cve_id": "CVE-2025-99999",
                "summary": "SQLi in widget-pkg",
                "cwes": [{"cwe_id": "CWE-89"}],
                "vulnerabilities": [{"package": {"ecosystem": "pip", "name": "widget-pkg"}}],
            }
        ]
        fake_epss = {"data": [{"cve": "CVE-2025-99999", "epss": "0.82", "percentile": "0.99", "date": "2026-12-20"}]}
        fake_kev = {"vulnerabilities": [{"cveID": "CVE-2025-99999", "dateAdded": "2026-12-01", "dueDate": "2026-12-22", "knownRansomwareCampaignUse": "Unknown"}]}

        def _fake_http(url, **kwargs):
            host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
            if host == "services.nvd.nist.gov":
                return fake_nvd
            if host == "api.first.org":
                return fake_epss
            if host == "cisa.gov" or host.endswith(".cisa.gov"):
                return fake_kev
            if host == "pypistats.org" or host.endswith(".pypistats.org"):
                return {"data": {"last_month": 2_500_000}}
            return None

        with tempfile.TemporaryDirectory() as tmp:
            with patch("delta_t.intel._http_get_json", side_effect=_fake_http), patch(
                "delta_t.intel._gh_api_get", return_value=fake_ghsa
            ), patch(
                "delta_t.repo_intel.fetch_registry_downloads",
                return_value=RegistryTelemetry("pypi", "widget-pkg", 2_500_000, source="pypistats.org (30d)"),
            ):
                res = assess_vulnerability(
                    repo_target=tmp,
                    cve="CVE-2025-99999",
                    asset_type="library",
                    exposure="internet",
                    use_cache=False,
                )

            # Auto-populated CVSS 4.0, CWE-89, EPSS=0.82, KEV=True, PoC=True, PyPI 2.5M dl!
            self.assertEqual(res.cwe.cwe_id, "CWE-89")
            self.assertEqual(res.cvss.version, "4.0")
            self.assertEqual(res.cvss.base_score, 9.3)
            self.assertTrue(res.extra_factors["in_kev"])
            self.assertTrue(res.extra_factors["has_poc"])
            self.assertAlmostEqual(res.extra_factors["epss"], 0.82)
            self.assertEqual(res.carver_v.criticality, 5)  # 2.5M 30d PyPI downloads
            self.assertEqual(res.carver_v.effect, 5)
            self.assertEqual(res.carver_v.ssvc_decision, "ACT")
            self.assertIsNotNone(res.carver_v.ooda.lambda_per_day)

    def test_kev_file_and_bad_id_validation(self) -> None:
        with self.assertRaises(ValueError):
            enrich_advisory(cve="NOT-A-CVE", offline=True)
        with self.assertRaises(ValueError):
            enrich_advisory(ghsa="BAD-GHSA", offline=True)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "kev.json"
            p.write_text('{"vulnerabilities": [{"cveID": "CVE-2024-0001", "dateAdded": "2024-01-01"}]}')
            self.assertIsNotNone(check_cisa_kev("CVE-2024-0001", kev_file=str(p), offline=True))
            self.assertIsNone(check_cisa_kev("CVE-2024-9999", kev_file=str(p), offline=True))


if __name__ == "__main__":
    unittest.main()
