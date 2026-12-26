"""Tests for SARIF v2.1.0 output, JSON Schema contract, CLI policy gates, and legacy shim."""

import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from contextlib import redirect_stdout

import carver_v
from delta_t.calculator import assess_vulnerability
from delta_t.cli import main as cli_main
from delta_t.sarif import SARIF_SCHEMA, assessment_to_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestSarifSchemaAndCLI(unittest.TestCase):
    def test_json_schema_file_and_payload_contract(self) -> None:
        schema_path = REPO_ROOT / "schemas" / "carver-v-1.0.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")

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

        # Verify all top-level required fields declared in schema exist
        for req in schema["required"]:
            self.assertIn(req, payload)
        self.assertEqual(payload["schema_version"], schema["properties"]["schema_version"]["const"])
        vec_pat = schema["properties"]["carver_v"]["properties"]["vector"]["pattern"]
        self.assertRegex(payload["carver_v"]["vector"], vec_pat)
        mt_pat = schema["properties"]["standalone_mitigation_tempo"]["properties"]["token"]["pattern"]
        self.assertRegex(payload["standalone_mitigation_tempo"]["token"], mt_pat)
        self.assertIn(payload["carver_v"]["gov_cisa_ssvc_decision"], ["ACT", "ATTEND", "TRACK*", "TRACK"])
        self.assertIn("survival", payload["delta_t"])
        self.assertEqual(payload["inputs"]["cwe"]["member_cwes"], ["CWE-89", "CWE-20"])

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
        result = run["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(result["properties"]["cisa_ssvc_decision"], "ACT")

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
        self.assertEqual(carver_v.__version__, "0.3.1")
        self.assertTrue(carver_v.__version__.startswith("0."))
        self.assertTrue(callable(carver_v.assess_vulnerability))
        self.assertTrue(callable(carver_v.parse_cvss))


if __name__ == "__main__":
    unittest.main()
