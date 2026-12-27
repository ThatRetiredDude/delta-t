"""Tests for SARIF v2.1.0 output, Draft 2020-12 JSON Schema contract, CLI policy gates, and legacy shim."""

from __future__ import annotations

from contextlib import redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest

import carver_v
from delta_t._version import __version__
from delta_t.calculator import assess_vulnerability
from delta_t.cli import main as cli_main
from delta_t.sarif import SARIF_SCHEMA, assessment_to_sarif

try:
    from jsonschema import Draft202012Validator
except ImportError:
    Draft202012Validator = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "schemas" / "carver-v-1.0.schema.json"


class TestSarifSchemaAndCLI(unittest.TestCase):
    def test_json_schema_file_and_payload_contract(self) -> None:
        raw_schema = SCHEMA_PATH.read_text(encoding="utf-8")
        schema = json.loads(raw_schema)
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(schema["properties"]["schema_version"]["const"], "carver-v/1.1-draft")
        self.assertNotIn("cisa_deployer_2_0_3", raw_schema)

        with tempfile.TemporaryDirectory() as tmp:
            res = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-89,CWE-20",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                exposure="internet",
                mission_tier="hvasset",
                epss=0.42,
                has_poc=True,
                offline=True,
            )
            payload = res.to_dict()

        for req in schema["required"]:
            self.assertIn(req, payload)
        self.assertEqual(payload["schema_version"], "carver-v/1.1-draft")
        vec_pat = schema["properties"]["carver_v"]["properties"]["vector"]["pattern"]
        self.assertRegex(payload["carver_v"]["vector"], vec_pat)
        mt_pat = schema["properties"]["standalone_mitigation_tempo"]["properties"]["token"]["pattern"]
        self.assertRegex(payload["standalone_mitigation_tempo"]["token"], mt_pat)
        self.assertIn(payload["carver_v"]["ssvc_decision"], ["ACT", "ATTEND", "TRACK*", "TRACK"])
        self.assertEqual(
            payload["carver_v"]["gov_cisa_ssvc_decision"],
            payload["carver_v"]["ssvc_decision"],
        )
        self.assertIn("survival", payload["delta_t"])
        self.assertEqual(payload["inputs"]["cwe"]["member_cwes"], ["CWE-89", "CWE-20"])

    def test_draft202012_jsonschema_validation_coordinator_and_deployer(self) -> None:
        if Draft202012Validator is None:
            if os.environ.get("DELTA_T_REQUIRE_JSONSCHEMA") == "1":
                self.fail(
                    "jsonschema is required when DELTA_T_REQUIRE_JSONSCHEMA=1 "
                    "(install dev-only `jsonschema>=4.20`)."
                )
            self.skipTest("jsonschema not installed (enforced in CI via DELTA_T_REQUIRE_JSONSCHEMA=1)")

        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_file = tmp_path / "ops-config.toml"
            cfg_file.write_text(
                '[ssvc]\nrole = "deployer"\n\n[tempo]\ntau_d_minutes = 60\nmt_evidence_ref = "RUNBOOK-42"\n',
                encoding="utf-8",
            )

            cases = [
                # Coordinator vectors (CVSS v4.0, v3.1, numeric CBS, KEV/EPSS)
                dict(
                    label="coord-v4-act",
                    cwe="CWE-89,CWE-20",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    exposure="internet",
                    mission_tier="hvasset",
                    in_kev=True,
                    epss=0.92,
                ),
                dict(
                    label="coord-v31-attend",
                    cwe="CWE-78",
                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    exposure="internet",
                    mission_tier="hvasset",
                    has_poc=True,
                    epss=0.25,
                ),
                dict(
                    label="coord-numeric-track",
                    cwe="CWE-400",
                    cvss="5.3",
                    exposure="internal",
                    mission_tier="sandbox",
                ),
                # Deployer vectors hitting all 4 CERT/CC outcomes + explicit config
                dict(
                    label="deployer-defer",
                    cwe="CWE-400",
                    cvss="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                    ssvc_role="deployer",
                    ssvc_exposure="small",
                    safety_impact="negligible",
                    mission_impact="degraded",
                ),
                dict(
                    label="deployer-scheduled",
                    cwe="CWE-79",
                    cvss="CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N",
                    ssvc_role="deployer",
                    ssvc_exposure="controlled",
                    safety_impact="negligible",
                    mission_impact="mef_failure",
                ),
                dict(
                    label="deployer-out-of-cycle",
                    cwe="CWE-89",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    ssvc_role="deployer",
                    ssvc_exposure="controlled",
                    safety_impact="negligible",
                    mission_impact="mef_failure",
                    in_kev=True,
                    epss=0.80,
                ),
                dict(
                    label="deployer-immediate-with-config",
                    cwe="CWE-78",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    ssvc_exposure="open",
                    safety_impact="negligible",
                    mission_impact="mission_failure",
                    in_kev=True,
                    epss=0.95,
                    config_path=str(cfg_file),
                ),
            ]

            deployer_sample = None
            for case in cases:
                label = case.pop("label")
                res = assess_vulnerability(repo_target=tmp, offline=True, **case)
                payload = res.to_dict()
                errors = sorted(validator.iter_errors(payload), key=lambda e: list(e.path))
                self.assertEqual(
                    errors,
                    [],
                    f"Schema validation failed for {label}: {[e.message for e in errors]}",
                )
                if payload["carver_v"]["ssvc_decision_tree"]["role"] == "deployer":
                    deployer_sample = payload

            # Validate `manual --json` output against Draft 2020-12 schema
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "manual", "-C", "5", "-A", "5", "-R", "5", "-V", "5", "-E", "5", "-Rz", "5", "-MT", "4",
                    "--epss", "0.35", "--kev", "--json",
                ])
            self.assertEqual(rc, 0)
            manual_payload = json.loads(buf.getvalue())
            manual_errors = [e.message for e in validator.iter_errors(manual_payload)]
            self.assertEqual(manual_errors, [])

        # Negative schema checks: Deployer payload MUST fail if mislabeled as CISA Coordinator
        assert deployer_sample is not None
        bad_cisa_field = copy.deepcopy(deployer_sample)
        bad_cisa_field["carver_v"]["gov_cisa_ssvc_decision"] = "ACT"
        self.assertTrue(list(validator.iter_errors(bad_cisa_field)))

        bad_legacy_tree = copy.deepcopy(deployer_sample)
        bad_legacy_tree["carver_v"]["ssvc_decision_tree"]["tree_id"] = "cisa_deployer_2_0_3"
        self.assertTrue(list(validator.iter_errors(bad_legacy_tree)))

        bad_coord_verb = copy.deepcopy(deployer_sample)
        bad_coord_verb["carver_v"]["ssvc_decision"] = "ACT"
        self.assertTrue(list(validator.iter_errors(bad_coord_verb)))

    def test_sarif_v210_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                offline=True,
            )
            sarif = assessment_to_sarif(res)

        self.assertEqual(sarif["$schema"], SARIF_SCHEMA)
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "delta-t")
        rule = run["tool"]["driver"]["rules"][0]
        self.assertIn("security-severity", rule["properties"])
        self.assertIn("cisa/kev", rule["properties"]["tags"])
        self.assertIn("ssvc-role/coordinator", rule["properties"]["tags"])
        self.assertIn("CISA Coordinator SSVC v2.0.3", rule["fullDescription"]["text"])
        result = run["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["properties"]["ssvc_role"], "coordinator")
        self.assertEqual(result["properties"]["ssvc_decision"], "ACT")
        self.assertEqual(result["properties"]["cisa_ssvc_decision"], "ACT")
        self.assertIn("mt_evidence_level", result["properties"])

    def test_cli_formats_policy_gate_and_legacy_carver_v_shim(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sarif_out = Path(tmp) / "out.sarif"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "assess",
                    "--repo", tmp,
                    "--cwe", "CWE-89",
                    "--cvss", "8.8",
                    "--exposure", "internet",
                    "--mission-tier", "hvasset",
                    "--kev",
                    "--offline",
                    "--format", "json",
                    "--sarif-out", str(sarif_out),
                    "--fail-on", "ACT",
                ])
            # Policy gate MUST exit 2 because SSVC == ACT
            self.assertEqual(rc, 2)
            self.assertTrue(sarif_out.is_file())
            data = json.loads(buf.getvalue())
            self.assertEqual(data["schema_version"], "carver-v/1.1-draft")
            self.assertIsNone(data["standalone_mitigation_tempo"]["cvss_plus_mt_vector"])
            self.assertTrue(re.match(r"^CBS:8\.8/MT:[1-5]$", data["standalone_mitigation_tempo"]["mt_overlay"]))

            # Markdown output works cleanly
            md_buf = io.StringIO()
            with redirect_stdout(md_buf):
                rc2 = cli_main([
                    "assess", "--repo", tmp, "--cwe", "CWE-400", "--cvss", "5.3",
                    "--offline", "--format", "markdown",
                ])
            self.assertEqual(rc2, 0)
            self.assertIn("Δt (`delta-t`)", md_buf.getvalue())

        # Backwards-compatible `import carver_v` shim works and stays pre-beta (< 1.0.0)
        self.assertEqual(carver_v.__version__, __version__)
        self.assertTrue(carver_v.__version__.startswith("0."))
        self.assertTrue(callable(carver_v.assess_vulnerability))
        self.assertTrue(callable(carver_v.parse_cvss))


if __name__ == "__main__":
    unittest.main()
