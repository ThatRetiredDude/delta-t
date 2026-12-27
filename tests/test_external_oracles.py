# SPDX-License-Identifier: Apache-2.0
"""v0.3.5 External-Oracle Conformance Suite (zero runtime dependencies).

Independently validates delta-t against published external reference values:
  1. FIRST.org CVSS v3.0 (Base, Temporal, Environmental, and v3.0-vs-v3.1 rounding/ModifiedImpact differences).
  2. FIRST.org CVSS v3.1 (Base, Temporal, and Environmental reference vectors).
  3. FIRST.org CVSS v4.0 (Base, Threat, Environmental, Safety MSI:S/MSA:S, Supplemental metrics).
  4. Bugcrowd VRT priority oracle across all 27 catalog classes + 5 P1..P5 tiers (32 presets) & aliases.
  5. Structural conformance checks against vendored subsets of the OASIS SARIF v2.1.0 and OpenVEX v0.2.0 schemas
     (explicitly documented as structural conformance checks, not full $ref JSON Schema validation).
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from delta_t import (
    assess_vulnerability,
    assessments_to_openvex,
    assessments_to_sarif,
    parse_cvss,
    resolve_vrt,
)
from delta_t import vrt as vrt_mod

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "schemas"


class TestExternalOraclesV035(unittest.TestCase):
    def test_first_cvss_v31_reference_oracle_base_temporal_environmental(self) -> None:
        # Verified against FIRST.org CVSS v3.1 specification equations & independent Red Hat `cvss` reference oracle
        # Format: (vector, expected_base_score, expected_effective_score)
        cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, 10.0),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, 7.5),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", 4.2, 4.2),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, 7.8),
            ("CVSS:3.1/AV:A/AC:H/PR:H/UI:R/S:C/C:L/I:H/A:L", 6.5, 6.5),
            ("CVSS:3.1/AV:P/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H", 6.3, 6.3),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, 5.4),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, 0.0),
            # Temporal
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:C", 9.8, 8.5),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N/E:F/RL:O/RC:C", 7.1, 6.6),
            # Environmental (CR/IR/AR + Modified Base Metrics)
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N/MAV:A/CR:H", 6.4, 6.1),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H/E:P/RL:T/RC:R/CR:H/IR:H/AR:H/MAV:N/MAC:L/MS:C/MC:H/MI:H/MA:H", 9.0, 8.7),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L/CR:L/IR:L/AR:L/MAV:P/MAC:H/MPR:H/MUI:R/MS:U/MC:L/MI:N/MA:N", 5.3, 0.9),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N/CR:M/IR:M/AR:M/MS:C/MC:L/MI:L/MA:L", 5.8, 8.3),
        ]
        for vec, exp_base, exp_eff in cases:
            with self.subTest(vec=vec):
                p = parse_cvss(vec)
                self.assertEqual(p.version, "3.1")
                self.assertEqual(p.base_score, exp_base)
                self.assertEqual(p.effective_score, exp_eff)

    def test_first_cvss_v30_reference_oracle_and_v30_vs_v31_divergences(self) -> None:
        # Verified against FIRST.org CVSS v3.0 specification equations & independent Red Hat `cvss` reference oracle
        cases = [
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, 9.8),
            ("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:L/CR:H/IR:H/AR:H/MS:C/MC:H/MI:H/MA:H", 5.8, 8.3),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:L/CR:H/IR:M/AR:L/MAV:A/MAC:H/MPR:L/MUI:R/MS:C/MC:H/MI:L/MA:H", 7.1, 7.6),
            ("CVSS:3.0/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:L/A:N/E:P/RL:W/RC:R", 4.0, 3.6),
            ("CVSS:3.0/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H/CR:H/IR:H/AR:H/MS:C/MC:H/MI:H/MA:H", 8.6, 8.6),
        ]
        for vec, exp_base, exp_eff in cases:
            with self.subTest(vec=vec):
                p = parse_cvss(vec)
                self.assertEqual(p.version, "3.0")
                self.assertEqual(p.base_score, exp_base)
                self.assertEqual(p.effective_score, exp_eff)

        # Explicit v3.0 vs v3.1 ModifiedImpact (exponent ^15 vs 0.9731/^13) divergence checks
        v30_a = parse_cvss("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H/CR:H/IR:H/AR:H/MS:C/MC:H/MI:H/MA:H")
        v31_a = parse_cvss("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H/CR:H/IR:H/AR:H/MS:C/MC:H/MI:H/MA:H")
        self.assertEqual((v30_a.base_score, v30_a.effective_score), (7.2, 7.2))
        self.assertEqual((v31_a.base_score, v31_a.effective_score), (7.2, 7.3))

        v30_b = parse_cvss("CVSS:3.0/AV:P/AC:H/PR:L/UI:R/S:C/C:L/I:H/A:L/CR:H/IR:H/AR:H/MS:C/MC:L/MI:H/MA:L")
        v31_b = parse_cvss("CVSS:3.1/AV:P/AC:H/PR:L/UI:R/S:C/C:L/I:H/A:L/CR:H/IR:H/AR:H/MS:C/MC:L/MI:H/MA:L")
        self.assertEqual((v30_b.base_score, v30_b.effective_score), (6.1, 6.9))
        self.assertEqual((v31_b.base_score, v31_b.effective_score), (6.1, 7.0))

    def test_first_cvss_v40_reference_oracle_base_threat_environmental_safety(self) -> None:
        # Verified against FIRST.org CVSS v4.0 Examples + MacroVector reference implementation & Red Hat `cvss` oracle
        cases = [
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
            ("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.7),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 8.7),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.1),
            ("CVSS:4.0/AV:L/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.5),
            ("CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3),
            ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0),
            ("CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:P/VC:H/VI:L/VA:L/SC:L/SI:L/SA:N", 5.2),
            ("CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 8.7),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
            # Threat (E)
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", 8.9),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A", 9.3),
            # Threat + Environmental + Safety (MSI:S / MSA:S) + Supplemental
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U/CR:L/IR:L/AR:L", 6.5),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N/MSI:S/MSA:S", 9.1),
            ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:N/MPR:N/MSI:S", 10.0),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P/CR:H/IR:H/AR:H/MAV:L/MAC:H/MAT:P", 7.4),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:P/AU:Y/R:I/V:C/RE:H/U:Red", 9.3),
        ]
        for vec, exp_eff in cases:
            with self.subTest(vec=vec):
                p = parse_cvss(vec)
                self.assertEqual(p.version, "4.0")
                self.assertEqual(p.effective_score, exp_eff)

    def test_bugcrowd_vrt_priority_oracle_all_27_classes_and_5_tiers(self) -> None:
        # Canonical Bugcrowd VRT priority oracle for all 27 cataloged classes
        expected_priorities = {
            "server_side_injection.remote_code_execution_rce": 1,
            "server_side_injection.sql_injection": 1,
            "server_side_injection.command_injection": 1,
            "server_side_injection.ssti": 1,
            "insecure_deserialization": 1,
            "server_side_request_forgery_ssrf.internal_high_impact": 1,
            "broken_authentication_and_session_management.authentication_bypass": 1,
            "xml_external_entity_injection_xxe": 1,
            "sensitive_data_exposure.hardcoded_secrets": 1,
            "broken_access_control.idor": 2,
            "broken_access_control.privilege_escalation": 2,
            "cross_site_scripting_xss.stored": 2,
            "server_side_injection.file_inclusion_path_traversal": 2,
            "server_side_injection.http_request_smuggling": 2,
            "server_side_request_forgery_ssrf": 2,
            "cross_site_scripting_xss.reflected": 3,
            "cross_site_request_forgery_csrf": 3,
            "application_level_denial_of_service_dos": 3,
            "broken_authentication_and_session_management.session_fixation": 3,
            "server_security_misconfiguration.misconfigured_cors": 3,
            "unvalidated_redirects_and_forwards.open_redirect": 4,
            "clickjacking": 4,
            "sensitive_data_exposure.visible_detailed_error_page": 4,
            "csv_injection": 4,
            "lack_of_binary_hardening": 5,
            "server_security_misconfiguration.missing_security_headers": 5,
            "broken_authentication_and_session_management.no_password_policy": 5,
        }
        self.assertEqual(set(vrt_mod._VRT_CATALOG.keys()), set(expected_priorities.keys()))
        self.assertEqual(len(vrt_mod._VRT_CATALOG), 27)
        self.assertEqual(len(vrt_mod._TIER_PROFILES), 5)

        for vrt_id, exp_prio in expected_priorities.items():
            prof = resolve_vrt(vrt_id)
            self.assertEqual(prof.priority, exp_prio, f"VRT priority mismatch for {vrt_id}")
            self.assertRegex(prof.default_cwe, r"^CWE-\d+$")
            p31 = parse_cvss(prof.default_cvss_v31)
            p40 = parse_cvss(prof.default_cvss_v40)
            self.assertEqual(p31.version, "3.1")
            self.assertEqual(p40.version, "4.0")
            if exp_prio == 5:
                self.assertEqual(p31.base_score, 0.0)
                self.assertEqual(p40.base_score, 0.0)

        # Tier priors P1..P5 strictly decrease monotonically in baseline EPSS & CVSS base score
        tier_profs = [resolve_vrt(f"P{i}") for i in range(1, 6)]
        for i in range(4):
            self.assertGreater(tier_profs[i].baseline_epss, tier_profs[i + 1].baseline_epss)
            self.assertGreater(
                parse_cvss(tier_profs[i].default_cvss_v31).base_score,
                parse_cvss(tier_profs[i + 1].default_cvss_v31).base_score,
            )

        # Every alias resolves cleanly to a catalog entry
        for alias, target in vrt_mod._ALIASES.items():
            self.assertEqual(resolve_vrt(alias).vrt_id, target)

    def test_sarif_210_and_openvex_020_structural_conformance_checks(self) -> None:
        """Structural conformance checks against vendored subsets of OASIS SARIF v2.1.0 & OpenVEX v0.2.0."""
        sarif_spec = json.loads((SCHEMA_FIXTURES / "sarif_2_1_0_subset.json").read_text(encoding="utf-8"))
        vex_spec = json.loads((SCHEMA_FIXTURES / "openvex_0_2_0_subset.json").read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package.json").write_text(
                json.dumps({"name": "svc", "dependencies": {"express": "^4.18.0"}, "devDependencies": {"jest": "^29.0.0"}}),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "app.js").write_text("import express from 'express';\nexpress();\n", encoding="utf-8")

            a_coord = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                in_kev=True,
                mission_tier="hvasset",
                package="npm:express",
                ssvc_role="coordinator",
                offline=True,
            )
            a_deployer_imm = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-78",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:P/AU:Y",
                in_kev=True,
                mission_tier="hvasset",
                safety_impact="critical",
                package="npm:express",
                ssvc_role="deployer",
                offline=True,
            )
            a_pruned = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-1333",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                package="npm:jest",
                ssvc_role="deployer",
                offline=True,
            )

            # 1. SARIF v2.1.0 structural conformance
            sarif = assessments_to_sarif([a_coord, a_deployer_imm, a_pruned])
            for k in sarif_spec["required_top_level"]:
                self.assertIn(k, sarif)
            self.assertEqual(sarif["$schema"], sarif_spec["expected_schema"])
            self.assertEqual(sarif["version"], sarif_spec["expected_version"])
            self.assertEqual(len(sarif["runs"]), 1)
            run = sarif["runs"][0]
            driver = run["tool"]["driver"]
            for k in sarif_spec["required_driver_fields"]:
                self.assertIn(k, driver)
            rule_ids = [r["id"] for r in driver["rules"]]
            for rule in driver["rules"]:
                for k in sarif_spec["required_rule_fields"]:
                    self.assertIn(k, rule)
                self.assertRegex(rule["name"], sarif_spec["rule_name_regex"])
                self.assertIn(rule["defaultConfiguration"]["level"], sarif_spec["valid_levels"])
                self.assertIn(rule["properties"]["precision"], sarif_spec["valid_precisions"])
            self.assertEqual(len(run["results"]), 3)
            for res in run["results"]:
                for k in sarif_spec["required_result_fields"]:
                    self.assertIn(k, res)
                self.assertIn(res["level"], sarif_spec["valid_levels"])
                self.assertEqual(rule_ids[res["ruleIndex"]], res["ruleId"])
                self.assertTrue(isinstance(res["message"]["text"], str) and res["message"]["text"])
                loc = res["locations"][0]["physicalLocation"]
                self.assertTrue(loc["artifactLocation"]["uri"])
            # Deployer IMMEDIATE MUST map to SARIF error level (not downgraded to note!)
            self.assertEqual(run["results"][1]["level"], "error")

            # 2. OpenVEX v0.2.0 structural conformance
            vex = assessments_to_openvex([a_coord, a_deployer_imm, a_pruned], author="oracle-check")
            for k in vex_spec["required_top_level"]:
                self.assertIn(k, vex)
            self.assertEqual(vex["@context"], vex_spec["expected_context"])
            self.assertRegex(vex["timestamp"], vex_spec["rfc3339_utc_regex"])
            self.assertIsInstance(vex["version"], int)
            self.assertGreaterEqual(vex["version"], 1)
            self.assertEqual(len(vex["statements"]), 3)
            for stmt in vex["statements"]:
                for k in vex_spec["required_statement_fields"]:
                    self.assertIn(k, stmt)
                self.assertIn(stmt["status"], vex_spec["valid_statuses"])
                self.assertRegex(stmt["timestamp"], vex_spec["rfc3339_utc_regex"])
                self.assertTrue(stmt["vulnerability"].get("@id"))
                self.assertTrue(stmt["vulnerability"].get("name"))
                self.assertTrue(stmt["products"][0]["@id"].startswith(vex_spec["purl_prefix"]))
                if stmt["status"] == "not_affected":
                    self.assertIn(stmt.get("justification"), vex_spec["valid_justifications"])
                    self.assertTrue(stmt.get("impact_statement"))
                elif stmt["status"] == "affected":
                    self.assertTrue(stmt.get("action_statement"))
                    self.assertRegex(stmt.get("action_statement_timestamp", ""), vex_spec["rfc3339_utc_regex"])
            self.assertEqual(vex["statements"][2]["status"], "not_affected")


if __name__ == "__main__":
    unittest.main()
