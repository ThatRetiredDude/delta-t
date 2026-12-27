"""Tests for Feature Track #3 bridges: SSVC Deployer, OpenVEX v0.2.0, CycloneDX/SPDX, Sample Dampening, Workspaces."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from delta_t import (
    CERTCC_DEPLOYER_TABLE,
    CERTCC_HUMAN_IMPACT_TABLE,
    CISA_SSVC_DEPLOYER_LEGACY_TABLE,
    CISA_SSVC_DEPLOYER_TABLE,
    CISA_SSVC_TABLE,
    OPENVEX_CONTEXT,
    SSVCInputs,
    assess_batch_report,
    assess_vulnerability,
    assessments_to_openvex,
    inspect_local_codebase,
    parse_scanner_report,
)


class TestV030Bridges(unittest.TestCase):
    def test_ssvc_deployer_vs_coordinator_trees_and_plumbing(self) -> None:
        self.assertEqual(len(CISA_SSVC_TABLE), 36)
        self.assertEqual(len(CERTCC_DEPLOYER_TABLE), 72)
        self.assertEqual(len(CERTCC_HUMAN_IMPACT_TABLE), 16)
        self.assertEqual(len(CISA_SSVC_DEPLOYER_LEGACY_TABLE), 36)
        self.assertIs(CISA_SSVC_DEPLOYER_TABLE, CISA_SSVC_DEPLOYER_LEGACY_TABLE)

        # Verify deprecated 0.3.x deployer-legacy alias still produces legacy stricter-Coordinator behavior
        expected_legacy_diffs = {
            ("poc", "yes", "total", "medium"): ("TRACK*", "ATTEND"),
            ("poc", "yes", "total", "high"): ("ATTEND", "ACT"),
            ("active", "no", "partial", "medium"): ("TRACK", "ATTEND"),
            ("active", "no", "total", "medium"): ("ATTEND", "ACT"),
            ("active", "yes", "partial", "medium"): ("ATTEND", "ATTEND"),
            ("active", "yes", "total", "medium"): ("ACT", "ACT"),
        }
        for key, (coord_exp, leg_exp) in expected_legacy_diffs.items():
            c_in = SSVCInputs(*key, role="coordinator")
            l_in = SSVCInputs(*key, role="deployer-legacy")
            self.assertEqual(c_in.evaluate(), coord_exp)
            self.assertEqual(l_in.evaluate(), leg_exp)
            self.assertEqual(c_in.to_dict()["tree_id"], "cisa_coordinator_2_0_3")
            self.assertEqual(l_in.to_dict()["tree_id"], "legacy_deployer_0_3_x_deprecated")
            self.assertTrue(l_in.to_dict()["deprecated"])

        # Authentic 72-row CERT/CC Deployer v1.0.0 direct evaluation
        dep_imm = SSVCInputs(
            exploitation="active",
            automatable="yes",
            role="deployer",
            exposure="open",
            safety_impact="critical",
            mission_impact="mef_failure",
        )
        self.assertEqual(dep_imm.evaluate(), "IMMEDIATE")
        self.assertEqual(dep_imm.to_dict()["tree_id"], "certcc_deployer_1_0_0")
        self.assertEqual(dep_imm.to_dict()["human_impact"], "high")
        self.assertEqual(dep_imm.to_dict()["coordinator_equivalent"], "ACT")

        # Sandbox/low mission remains DEFER under Deployer when unexploited/small
        self.assertEqual(
            SSVCInputs(
                exploitation="none",
                automatable="no",
                role="deployer",
                exposure="small",
                safety_impact="negligible",
                mission_impact="degraded",
            ).evaluate(),
            "DEFER",
        )

        # Invalid role raises ValueError
        with self.assertRaises(ValueError):
            SSVCInputs("none", "no", "partial", "low", role="invalid").evaluate()

        with tempfile.TemporaryDirectory() as td:
            # PoC + automatable + internet(open) + prod(mef_support_crippled, SI=negligible -> HI=low)
            r_coord = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                mission_tier="prod",
                has_poc=True,
                ssvc_role="coordinator",
                offline=True,
            )
            r_dep = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                mission_tier="prod",
                has_poc=True,
                ssvc_role="deployer",
                offline=True,
            )
            r_dep_hi = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                mission_tier="hvasset",
                safety_impact="critical",
                has_poc=True,
                ssvc_role="deployer",
                offline=True,
            )
            self.assertEqual(r_coord.carver_v.ssvc_decision, "TRACK*")
            self.assertEqual(r_dep.carver_v.ssvc_decision, "SCHEDULED")
            self.assertEqual(r_dep_hi.carver_v.ssvc_decision, "OUT-OF-CYCLE")
            self.assertEqual(r_dep.extra_factors["ssvc_role"], "deployer")
            self.assertEqual(r_dep.to_dict()["carver_v"]["ssvc_decision_tree"]["tree_id"], "certcc_deployer_1_0_0")
            self.assertEqual(r_dep.to_dict()["carver_v"]["ssvc_decision_tree"]["human_impact_tree_id"], "certcc_human_impact_1_0_0")

            with self.assertRaises(ValueError):
                assess_vulnerability(repo_target=td, cwe="CWE-89", cvss="8.8", ssvc_role="bogus", offline=True)

    def test_openvex_v020_not_affected_and_affected_statements(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "package.json").write_text(
                json.dumps({
                    "name": "my-service",
                    "dependencies": {"express": "^4.18.0"},
                    "devDependencies": {"jest": "^29.0.0"},
                }),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "server.js").write_text(
                "import express from 'express';\nconst app = express();\napp.listen(3000);\n",
                encoding="utf-8",
            )

            # 1. Dev-only dependency -> A-DEV-DEP-ONLY -> OpenVEX `not_affected`
            a_dev = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-1333",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                package="npm:jest",
                offline=True,
            )
            # 2. Runtime imported dependency -> OpenVEX `affected`
            a_run = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                package="npm:express",
                has_poc=True,
                offline=True,
            )

            vex = assessments_to_openvex([a_dev, a_run], author="secops-bot")
            self.assertEqual(vex["@context"], OPENVEX_CONTEXT)
            self.assertEqual(vex["author"], "secops-bot")
            self.assertEqual(vex["version"], 1)
            self.assertTrue(vex["tooling"].startswith("delta-t/"))
            self.assertEqual(len(vex["statements"]), 2)

            s_not_aff, s_aff = vex["statements"]
            self.assertEqual(s_not_aff["status"], "not_affected")
            self.assertEqual(s_not_aff["justification"], "vulnerable_code_not_in_execute_path")
            self.assertIn("A-DEV-DEP-ONLY", s_not_aff["impact_statement"])
            self.assertEqual(s_not_aff["products"], [{"@id": "pkg:npm/jest"}])

            self.assertEqual(s_aff["status"], "affected")
            self.assertIn("action_statement", s_aff)
            self.assertIn("action_statement_timestamp", s_aff)
            self.assertIn("SSVC=", s_aff["action_statement"])
            self.assertIn("MT:", s_aff["action_statement"])
            self.assertEqual(s_aff["products"], [{"@id": "pkg:npm/express"}])

    def test_cyclonedx_and_spdx_sbom_parsing_and_malformed_resilience(self) -> None:
        cdx = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"bom-ref": "comp-req", "name": "requests", "purl": "pkg:pypi/requests@2.31.0"},
                {"bom-ref": "comp-next", "name": "next", "purl": "pkg:npm/%40vercel/next@14.0.0"},
            ],
            "vulnerabilities": [
                {
                    "id": "CVE-2023-32681",
                    "description": "Proxy-Authorization header leak",
                    "cwes": [200],
                    "ratings": [{"vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", "score": 6.1}],
                    "affects": [{"ref": "comp-req"}],
                },
                {
                    "id": "GHSA-f82v-jwr5-mffw",
                    "cwes": ["CWE-863"],
                    "ratings": [{"severity": "critical"}],
                    "affects": [{"ref": "comp-next"}],
                },
            ],
        }
        fmt_cdx, f_cdx = parse_scanner_report(json.dumps(cdx))
        self.assertEqual(fmt_cdx, "cyclonedx")
        self.assertEqual(len(f_cdx), 2)
        self.assertEqual(f_cdx[0].cve_id, "CVE-2023-32681")
        self.assertEqual(f_cdx[0].cwe_ids, ["CWE-200"])
        self.assertEqual(f_cdx[0].package, "pypi:requests")
        self.assertEqual(f_cdx[1].ghsa_id, "GHSA-f82v-jwr5-mffw")
        self.assertEqual(f_cdx[1].package, "npm:@vercel/next")

        spdx = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "name": "flask",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": "pkg:pypi/flask@2.2.0",
                        },
                        {
                            "referenceCategory": "SECURITY",
                            "referenceType": "advisory",
                            "referenceLocator": "https://nvd.nist.gov/vuln/detail/CVE-2023-30861",
                            "comment": "CWE-539 cookie leak",
                            "score": "7.5",
                        },
                    ],
                }
            ],
        }
        fmt_spdx, f_spdx = parse_scanner_report(json.dumps(spdx))
        self.assertEqual(fmt_spdx, "spdx")
        self.assertEqual(len(f_spdx), 1)
        self.assertEqual(f_spdx[0].cve_id, "CVE-2023-30861")
        self.assertEqual(f_spdx[0].cwe_ids, ["CWE-539"])
        self.assertEqual(f_spdx[0].package, "pypi:flask")

        # Malformed CycloneDX / SPDX payloads must not crash
        for bad in (
            json.dumps({"bomFormat": "CycloneDX", "components": "bad", "vulnerabilities": ["bad", {"id": "CVE-2024-0001", "ratings": "bad", "affects": "bad", "cwes": "bad"}]}),
            json.dumps({"spdxVersion": "SPDX-2.3", "packages": ["bad", {"name": "x", "externalRefs": ["bad", {"referenceCategory": "SECURITY", "referenceLocator": "CVE-2024-0002"}]}]}),
        ):
            fmt, items = parse_scanner_report(bad)
            self.assertIn(fmt, ("cyclonedx", "spdx"))
            self.assertIsInstance(items, list)

        # Batch assessment plumbs ssvc_role cleanly on CycloneDX SBOM
        with tempfile.TemporaryDirectory() as td:
            sbom_p = Path(td) / "bom.cdx.json"
            sbom_p.write_text(json.dumps(cdx), encoding="utf-8")
            bres = assess_batch_report(
                repo_target=td,
                report_path=str(sbom_p),
                ssvc_role="deployer",
                offline=True,
            )
            self.assertEqual(bres.source_format, "cyclonedx")
            self.assertEqual(len(bres.assessments), 2)
            self.assertTrue(all(a.extra_factors["ssvc_role"] == "deployer" for a in bres.assessments))

    def test_sample_cookbook_repo_dampening_and_explicit_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sample_dir = Path(td) / "openai-cookbook"
            (sample_dir / "src").mkdir(parents=True)
            (sample_dir / "src" / "auth_jwt_stripe.py").write_text(
                "import jwt\nimport stripe\nimport cryptography\n"
                "def demo(t): return jwt.decode(t), stripe.Charge.create(), cryptography.__version__\n",
                encoding="utf-8",
            )

            insp = inspect_local_codebase(sample_dir)
            self.assertTrue(insp.is_sample_or_cookbook)
            self.assertGreaterEqual(len(insp.crown_jewel_markers), 3)

            # Under mission_tier="auto", cookbook/sample repo is dampened to C <= 3
            r_auto = assess_vulnerability(
                repo_target=str(sample_dir),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                mission_tier="auto",
                offline=True,
            )
            self.assertLessEqual(r_auto.carver_v.criticality, 3)
            self.assertTrue(any(e.rule_id == "C-SAMPLE-REPO-DAMPEN" for e in r_auto.audit_trail["C_criticality"]))

            # Explicit --mission-tier hvasset or prod MUST override sample dampening
            r_hva = assess_vulnerability(
                repo_target=str(sample_dir),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                mission_tier="hvasset",
                offline=True,
            )
            self.assertEqual(r_hva.carver_v.criticality, 5)

            r_prod = assess_vulnerability(
                repo_target=str(sample_dir),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                mission_tier="prod",
                offline=True,
            )
            self.assertEqual(r_prod.carver_v.criticality, 5)

    def test_monorepo_workspace_discovery_and_symlink_traversal_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as outside_td, tempfile.TemporaryDirectory() as td:
            outside = Path(outside_td) / "outside_pkg"
            outside.mkdir()
            (outside / "package.json").write_text(
                json.dumps({"name": "leaked-outside", "dependencies": {"secret-lib": "^1.0.0"}}),
                encoding="utf-8",
            )

            root = Path(td) / "my-monorepo"
            (root / "packages" / "api").mkdir(parents=True)
            (root / "crates" / "core").mkdir(parents=True)
            (root / "services" / "go-svc").mkdir(parents=True)

            # pnpm-workspace.yaml with legitimate glob + hostile traversal entry
            (root / "pnpm-workspace.yaml").write_text(
                "packages:\n  - 'packages/*'\n  - '../outside_pkg'\n",
                encoding="utf-8",
            )
            (root / "packages" / "api" / "package.json").write_text(
                json.dumps({"name": "@acme/api", "dependencies": {"fastify": "^4.0.0"}}),
                encoding="utf-8",
            )
            # Symlink member inside packages/ pointing outside root -> must be skipped!
            os.symlink(outside, root / "packages" / "escaped_link")

            # Cargo workspace
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/*", "../outside_pkg"]\n',
                encoding="utf-8",
            )
            (root / "crates" / "core" / "Cargo.toml").write_text(
                '[package]\nname = "acme-core"\n[dependencies]\nserde = "1.0"\n',
                encoding="utf-8",
            )

            # go.work workspace
            (root / "go.work").write_text(
                "go 1.22\nuse (\n\t./services/go-svc\n\t../outside_pkg\n)\n",
                encoding="utf-8",
            )
            (root / "services" / "go-svc" / "go.mod").write_text(
                "module example.com/gosvc\nrequire github.com/gin-gonic/gin v1.9.1\n",
                encoding="utf-8",
            )

            insp = inspect_local_codebase(root)
            self.assertIn("packages/api", insp.workspace_members)
            self.assertIn("crates/core", insp.workspace_members)
            self.assertIn("services/go-svc", insp.workspace_members)
            self.assertNotIn("packages/escaped_link", insp.workspace_members)

            self.assertIn("fastify", insp.runtime_dependencies)
            self.assertIn("serde", insp.runtime_dependencies)
            self.assertIn("gin", insp.runtime_dependencies)
            self.assertNotIn("secret-lib", insp.runtime_dependencies)
            self.assertEqual(insp.detected_archetype, "service")


if __name__ == "__main__":
    unittest.main()
