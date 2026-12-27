# SPDX-License-Identifier: Apache-2.0
"""v0.4.4 tests: Operational Doctrine, --contact-observed, --clock-origin, and Python <-> Edge parity."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from delta_t import (
    CLOCK_ORIGIN_VALUES,
    assess_batch_report,
    assess_vulnerability,
    assessment_to_sarif,
    cli,
    evaluate_manual,
    model,
    normalize_clock_origin,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "schemas" / "carver-v-1.0.schema.json"
WORKER_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "worker.mjs"
ENGINE_DATA_PATH = REPO_ROOT / "cloudflare-companion" / "src" / "engine_data.mjs"
ACTION_SCRIPT = REPO_ROOT / "scripts" / "run_action.py"


class TestClockOriginAndContactObservedCore(unittest.TestCase):
    def test_clock_origin_normalization_and_validation(self) -> None:
        self.assertEqual(
            CLOCK_ORIGIN_VALUES,
            (
                "unknown",
                "defect-introduction",
                "private-discovery",
                "public-disclosure",
                "contact-observed",
            ),
        )
        self.assertEqual(normalize_clock_origin(None), "unknown")
        self.assertEqual(normalize_clock_origin(""), "unknown")
        self.assertEqual(normalize_clock_origin("private_discovery"), "private-discovery")
        self.assertEqual(normalize_clock_origin("  Public Disclosure "), "public-disclosure")
        self.assertEqual(normalize_clock_origin("CONTACT-OBSERVED"), "contact-observed")

        for bad in ("yesterday", "internal", "active", 123):
            with self.assertRaises(ValueError):
                normalize_clock_origin(bad)  # type: ignore[arg-type]

    def test_contact_observed_preserves_exact_18_tau_a_86_delta_t_cardinality(self) -> None:
        tau_a_vals = set()
        delta_vals = set()
        for a in range(1, 6):
            for v in range(1, 6):
                for r in range(1, 6):
                    for kev in (False, True):
                        for rans in (False, True):
                            for poc in (False, True):
                                for contact in (False, True):
                                    t = model._interp_adversary_tau_a(
                                        a,
                                        v,
                                        r,
                                        in_kev=kev,
                                        kev_ransomware=rans,
                                        has_poc=poc,
                                        contact_observed=contact,
                                    )
                                    tau_a_vals.add(t)
                                    for m in model.MT_TAU_D_MINUTES.values():
                                        delta_vals.add(round(t - m, 1))
        self.assertEqual(len(tau_a_vals), 18)
        self.assertEqual(len(delta_vals), 86)

    def test_contact_observed_forces_active_ssvc_v5_rz5_and_collapses_tau_a_without_kev(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("def handle(x): return x\n", encoding="utf-8")

            baseline = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="prod",
                epss=0.002,
                in_kev=False,
                has_poc=False,
                offline=True,
                use_cache=False,
            )
            self.assertEqual(baseline.carver_v.ssvc_inputs.exploitation, "none")
            self.assertFalse(baseline.carver_v.ooda.contact_observed)
            self.assertEqual(baseline.carver_v.ooda.clock_origin, "unknown")

            contact = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="prod",
                epss=0.002,
                in_kev=False,
                has_poc=False,
                contact_observed=True,
                offline=True,
                use_cache=False,
            )
            cv = contact.carver_v
            self.assertEqual(cv.vulnerability, 5)
            self.assertEqual(cv.recognizability, 5)
            self.assertEqual(cv.ssvc_inputs.exploitation, "active")
            self.assertEqual(cv.ssvc_decision, "ACT")
            self.assertEqual(
                cv.ssvc_inputs.input_provenance["exploitation_source"],
                "operator_contact_observed",
            )
            self.assertTrue(cv.ooda.contact_observed)
            self.assertEqual(cv.ooda.clock_origin, "contact-observed")
            self.assertEqual(cv.ooda.tau_a_minutes, 15.0)

            v_rules = {e.rule_id for e in contact.audit_trail["V_vulnerability"]}
            rz_rules = {e.rule_id for e in contact.audit_trail["Rz_recognizability"]}
            ssvc_rules = {e.rule_id for e in contact.audit_trail["SSVC"]}
            self.assertIn("V-CONTACT-OBSERVED", v_rules)
            self.assertIn("RZ-CONTACT-OBSERVED", rz_rules)
            self.assertIn("SSVC-EXP-CONTACT-OBSERVED", ssvc_rules)

            # Adjacent (A=3) collapses to <= 30m; Local (A=2) collapses to <= 60m
            adj = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internal",
                mission_tier="prod",
                contact_observed=True,
                offline=True,
                use_cache=False,
            )
            self.assertEqual(adj.carver_v.accessibility, 3)
            self.assertEqual(adj.carver_v.ooda.tau_a_minutes, 30.0)

            local = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                exposure="internal",
                mission_tier="prod",
                contact_observed=True,
                offline=True,
                use_cache=False,
            )
            self.assertEqual(local.carver_v.accessibility, 2)
            self.assertEqual(local.carver_v.ooda.tau_a_minutes, 60.0)

    def test_clock_origin_implication_preservation_conflict_and_strict_deployer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

            # clock_origin='contact-observed' implies contact_observed=True
            implied = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                clock_origin="contact-observed",
                offline=True,
                use_cache=False,
            )
            self.assertTrue(implied.carver_v.ooda.contact_observed)
            self.assertEqual(implied.carver_v.ooda.clock_origin, "contact-observed")
            self.assertEqual(implied.carver_v.ssvc_inputs.exploitation, "active")

            # Pairing private-discovery + contact_observed=True preserves origin while activating contact
            paired = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-78",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                ssvc_role="deployer",
                safety_impact="negligible",
                mission_impact="mission_failure",
                strict_ssvc=True,
                clock_origin="private-discovery",
                contact_observed=True,
                offline=True,
                use_cache=False,
            )
            self.assertTrue(paired.carver_v.ooda.contact_observed)
            self.assertEqual(paired.carver_v.ooda.clock_origin, "private-discovery")
            self.assertEqual(paired.carver_v.ssvc_decision, "IMMEDIATE")
            self.assertEqual(
                paired.carver_v.ssvc_inputs.input_provenance["exploitation_source"],
                "operator_contact_observed",
            )

            # Conflicting clock_origin='contact-observed' + contact_observed=False fails closed
            with self.assertRaisesRegex(ValueError, "Conflicting inputs"):
                assess_vulnerability(
                    repo_target=str(repo),
                    cwe="CWE-78",
                    cvss="8.8",
                    clock_origin="contact-observed",
                    contact_observed=False,
                    offline=True,
                    use_cache=False,
                )

            # Manual helper enforces identical conflict & implication semantics
            manual_ok = evaluate_manual(
                c=4, a=5, r=4, v=3, e=4, rz=3, mt=3,
                clock_origin="private-discovery",
                contact_observed=True,
            )
            self.assertTrue(manual_ok.ooda.contact_observed)
            self.assertEqual(manual_ok.ooda.clock_origin, "private-discovery")
            self.assertEqual(manual_ok.ooda.tau_a_minutes, 15.0)
            self.assertEqual(manual_ok.ssvc_inputs.exploitation, "active")

            with self.assertRaisesRegex(ValueError, "Conflicting inputs"):
                evaluate_manual(
                    c=4, a=5, r=4, v=3, e=4, rz=3, mt=3,
                    clock_origin="contact-observed",
                    contact_observed=False,
                )

    def test_schema_validation_sarif_cli_batch_and_action_wiring(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "svc"
            repo.mkdir()
            (repo / "main.py").write_text("def run(): return 1\n", encoding="utf-8")

            # 1. Draft 2020-12 JSON schema validation (Coordinator + Deployer)
            res_coord = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                mission_tier="prod",
                clock_origin="private-discovery",
                contact_observed=True,
                offline=True,
                use_cache=False,
            )
            res_dep = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                exposure="internet",
                ssvc_role="deployer",
                safety_impact="negligible",
                mission_impact="mef_failure",
                clock_origin="contact-observed",
                offline=True,
                use_cache=False,
            )

            try:
                import jsonschema
            except ImportError:
                if os.environ.get("DELTA_T_REQUIRE_JSONSCHEMA") == "1":
                    self.fail("jsonschema required when DELTA_T_REQUIRE_JSONSCHEMA=1")
                jsonschema = None

            if jsonschema is not None:
                schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
                validator = jsonschema.Draft202012Validator(schema)
                for label, payload in (
                    ("coordinator", res_coord.to_dict()),
                    ("deployer", res_dep.to_dict()),
                ):
                    errs = list(validator.iter_errors(payload))
                    self.assertEqual(errs, [], f"{label} schema errors: {errs}")

            # 2. SARIF carries ooda/contact-observed tag and clock_origin/contact_observed props
            sarif = assessment_to_sarif(res_coord)
            run = sarif["runs"][0]
            self.assertIn("ooda/contact-observed", run["tool"]["driver"]["rules"][0]["properties"]["tags"])
            r_props = run["results"][0]["properties"]
            self.assertTrue(r_props["contact_observed"])
            self.assertEqual(r_props["clock_origin"], "private-discovery")

            # 3. CLI assess text, markdown, json + batch + manual
            for fmt, needle in (
                ("text", "OODA Clock (t_0)"),
                ("markdown", "OODA Clock (`t_0`)"),
            ):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = cli.main([
                        "assess", "--repo", str(repo), "--cwe", "CWE-89",
                        "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "--exposure", "internet", "--mission-tier", "prod",
                        "--clock-origin", "private-discovery", "--contact-observed",
                        "--offline", "--no-banner", "--format", fmt,
                    ])
                self.assertEqual(rc, 0)
                out = buf.getvalue()
                self.assertIn(needle, out)
                self.assertIn("private-discovery", out)

            report_file = root / "scan.jsonl"
            report_file.write_text(
                json.dumps({
                    "id": "F-1",
                    "cwe": "CWE-89",
                    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }) + "\n",
                encoding="utf-8",
            )
            batch_res = assess_batch_report(
                repo_target=str(repo),
                report_path=str(report_file),
                exposure="internet",
                mission_tier="prod",
                clock_origin="public-disclosure",
                contact_observed=True,
                offline=True,
                use_cache=False,
            )
            self.assertEqual(len(batch_res.assessments), 1)
            self.assertTrue(batch_res.assessments[0].carver_v.ooda.contact_observed)
            self.assertEqual(batch_res.assessments[0].carver_v.ooda.clock_origin, "public-disclosure")

            # 4. Isolated GitHub Action entrypoint (scripts/run_action.py)
            runner_temp = root / "runner_temp"
            runner_temp.mkdir()
            env = {
                **os.environ,
                "RUNNER_TEMP": str(runner_temp),
                "PYTHONUTF8": "1",
                "INPUT_TARGET_REPO": str(repo),
                "INPUT_CWE": "CWE-89",
                "INPUT_CVSS": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "INPUT_EXPOSURE": "internet",
                "INPUT_MISSION_TIER": "prod",
                "INPUT_CLOCK_ORIGIN": "private-discovery",
                "INPUT_CONTACT_OBSERVED": "true",
                "INPUT_OFFLINE": "true",
                "INPUT_SARIF_FILE": "",
            }
            proc = subprocess.run(
                [sys.executable, "-S", str(ACTION_SCRIPT)],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
            action_json = json.loads((runner_temp / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertTrue(action_json["delta_t"]["contact_observed"])
            self.assertEqual(action_json["delta_t"]["clock_origin"], "private-discovery")
            self.assertEqual(action_json["carver_v"]["ssvc_decision"], "ACT")


class TestEdgeContactAndDoctrineIntegrity(unittest.TestCase):
    def test_edge_contact_observed_parity_and_strict_validation(self) -> None:
        node = shutil.which("node")
        if not node:
            if os.environ.get("DELTA_T_REQUIRE_NODE") == "1":
                self.fail("node required when DELTA_T_REQUIRE_NODE=1")
            self.skipTest("node not installed")

        worker_uri = WORKER_PATH.resolve().as_uri()
        data_uri = ENGINE_DATA_PATH.resolve().as_uri()
        js = f"""
import assert from "node:assert/strict";
import {{ CLOCK_ORIGIN_VALUES }} from {json.dumps(data_uri)};
import {{ runEdgeAssessment }} from {json.dumps(worker_uri)};

globalThis.fetch = async () => new Response(JSON.stringify({{ message: "Not Found" }}), {{
  status: 404,
  headers: {{ "Content-Type": "application/json" }},
}});

const env = {{ APP_VERSION: "0.4.4" }};

assert.deepEqual(CLOCK_ORIGIN_VALUES, [
  "unknown",
  "defect-introduction",
  "private-discovery",
  "public-disclosure",
  "contact-observed",
]);

// 1. Contact observed without KEV/PoC forces V=5, Rz=5, active SSVC, tau_A=15m
const r1 = await runEdgeAssessment({{
  repo: "acme/svc",
  cwe: "CWE-89",
  cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  exposure: "internet",
  mission_tier: "prod",
  epss: 0.002,
  contact_observed: "true",
}}, env);
assert.equal(r1.carver_v.axes.V, 5);
assert.equal(r1.carver_v.axes.Rz, 5);
assert.equal(r1.carver_v.ssvc_decision, "ACT");
assert.equal(r1.carver_v.ssvc_decision_tree.input_provenance.exploitation_source, "operator_contact_observed");
assert.equal(r1.delta_t.contact_observed, true);
assert.equal(r1.delta_t.clock_origin, "contact-observed");
assert.equal(r1.delta_t.tau_a_minutes, 15);

// 2. Pairing private-discovery + contact_observed=true preserves origin
const r2 = await runEdgeAssessment({{
  repo: "acme/svc",
  cwe: "CWE-89",
  cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  exposure: "internet",
  ssvc_role: "deployer",
  safety_impact: "negligible",
  mission_impact: "mission_failure",
  clock_origin: "private-discovery",
  contact_observed: true,
}}, env);
assert.equal(r2.carver_v.ssvc_decision, "IMMEDIATE");
assert.equal(r2.delta_t.contact_observed, true);
assert.equal(r2.delta_t.clock_origin, "private-discovery");
assert.equal(r2.delta_t.tau_a_minutes, 15);

// 3. clock_origin='contact-observed' implies contact_observed=true even on AV:A (tau_A=30m) and AV:L (tau_A=60m)
const rAdj = await runEdgeAssessment({{
  repo: "acme/svc",
  cwe: "CWE-89",
  cvss: "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  exposure: "internal",
  mission_tier: "prod",
  clock_origin: "contact-observed",
}}, env);
assert.equal(rAdj.delta_t.contact_observed, true);
assert.equal(rAdj.delta_t.tau_a_minutes, 30);

const rLoc = await runEdgeAssessment({{
  repo: "acme/svc",
  cwe: "CWE-89",
  cvss: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
  exposure: "internal",
  mission_tier: "prod",
  clock_origin: "contact-observed",
}}, env);
assert.equal(rLoc.delta_t.contact_observed, true);
assert.equal(rLoc.delta_t.tau_a_minutes, 60);

// 4. Strict fail-closed rejections on invalid clock_origin, invalid contact_observed, or conflict
await assert.rejects(
  () => runEdgeAssessment({{ repo: "acme/svc", cwe: "CWE-89", cvss: "8.8", clock_origin: "bogus" }}, env),
  /Invalid clock_origin/
);
await assert.rejects(
  () => runEdgeAssessment({{ repo: "acme/svc", cwe: "CWE-89", cvss: "8.8", contact_observed: "maybe" }}, env),
  /Invalid boolean for contact_observed/
);
await assert.rejects(
  () => runEdgeAssessment({{
    repo: "acme/svc",
    cwe: "CWE-89",
    cvss: "8.8",
    clock_origin: "contact-observed",
    contact_observed: "false",
  }}, env),
  /Conflicting inputs/
);

console.log("EDGE_V044_OK");
"""
        proc = subprocess.run(
            [node, "--input-type=module", "-e", js],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}\nstdout={proc.stdout}")
        self.assertIn("EDGE_V044_OK", proc.stdout)

    def test_doctrine_docs_and_cross_links_present(self) -> None:
        doctrine = (REPO_ROOT / "DOCTRINE.md").read_text(encoding="utf-8")
        wiki_doc = (REPO_ROOT / "docs" / "wiki" / "00-Doctrine-Assumptions-and-OODA-Clock.md").read_text(
            encoding="utf-8"
        )
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        spec = (REPO_ROOT / "SPEC.md").read_text(encoding="utf-8")

        for text in (doctrine, wiki_doc):
            self.assertIn("Absence of evidence is not evidence of absence", text)
            self.assertIn("Unsuccessful Attack = Contact", text)
            self.assertIn("--contact-observed", text)
            self.assertIn("--clock-origin", text)

        self.assertIn("## What Δt Is, What It Is Not & Core Assumptions", readme)
        self.assertIn("DOCTRINE.md", readme)
        self.assertIn("DOCTRINE.md", spec)
        self.assertIn("operator_contact_observed", spec)


if __name__ == "__main__":
    unittest.main()
