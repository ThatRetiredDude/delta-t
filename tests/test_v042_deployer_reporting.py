# SPDX-License-Identifier: Apache-2.0
"""v0.4.2 reporting, CLI precedence, batch/HTML/SARIF, and Action wiring tests for CERT/CC Deployer SSVC."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from delta_t.batch import BatchAssessment, assess_batch_report
from delta_t.calculator import assess_vulnerability
from delta_t.cli import (
    _render_batch_markdown,
    _render_batch_text,
    _render_ingest_markdown,
    _render_ingest_text,
    _render_markdown,
    _render_text,
    main as cli_main,
)
from delta_t.fusion import IngestResult, TargetHierarchy
from delta_t.html_report import render_batch_html
from delta_t.sarif import assessment_to_sarif, assessments_to_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML_PATH = REPO_ROOT / "action.yml"


def _extract_action_python() -> str:
    raw = ACTION_YML_PATH.read_text(encoding="utf-8")
    m = re.search(r"python3 - <<'PYEOF'\n(.*?)\n\s*PYEOF", raw, re.DOTALL)
    if not m:
        raise AssertionError("Could not locate embedded Python script in action.yml")
    lines = m.group(1).splitlines()
    min_indent = min((len(ln) - len(ln.lstrip(" ")) for ln in lines if ln.strip()), default=0)
    return "\n".join(ln[min_indent:] if len(ln) >= min_indent else ln for ln in lines)


def _deployer_case_configs() -> list[tuple[str, dict]]:
    """Return 4 deterministic offline assessment kwarg dicts hitting DEFER, SCHEDULED, OUT-OF-CYCLE, IMMEDIATE."""
    return [
        (
            "DEFER",
            dict(
                cwe="CWE-400",
                cvss="CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                ssvc_role="deployer",
                ssvc_exposure="small",
                safety_impact="negligible",
                mission_impact="degraded",
                offline=True,
            ),
        ),
        (
            "SCHEDULED",
            dict(
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                ssvc_role="deployer",
                ssvc_exposure="controlled",
                safety_impact="negligible",
                mission_impact="mef_failure",
                offline=True,
            ),
        ),
        (
            "OUT-OF-CYCLE",
            dict(
                cwe="CWE-89",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                ssvc_role="deployer",
                ssvc_exposure="controlled",
                safety_impact="negligible",
                mission_impact="mef_failure",
                in_kev=True,
                offline=True,
            ),
        ),
        (
            "IMMEDIATE",
            dict(
                cwe="CWE-78",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                ssvc_role="deployer",
                ssvc_exposure="open",
                safety_impact="negligible",
                mission_impact="mission_failure",
                in_kev=True,
                offline=True,
            ),
        ),
    ]


class TestV042DeployerReporting(unittest.TestCase):
    def test_all_four_deployer_outcomes_across_text_json_markdown_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg_file = tmp_path / "deployer-policy.toml"
            cfg_file.write_text(
                '[ssvc]\nrole = "deployer"\n\n[tempo]\ntau_d_minutes = 90\nmt_evidence_ref = "TICKET-99"\n',
                encoding="utf-8",
            )

            assessments = []
            for expected_decision, kwargs in _deployer_case_configs():
                with self.subTest(decision=expected_decision):
                    res = assess_vulnerability(
                        repo_target=tmp,
                        config_path=str(cfg_file),
                        **kwargs,
                    )
                    assessments.append(res)

                    # 1. JSON payload
                    payload = res.to_dict()
                    self.assertEqual(payload["schema_version"], "carver-v/1.1-draft")
                    self.assertIsNotNone(payload["config_applied"])
                    self.assertEqual(payload["config_applied"]["source_path"], str(cfg_file))
                    cv = payload["carver_v"]
                    self.assertEqual(cv["ssvc_decision"], expected_decision)
                    self.assertIsNone(cv["gov_cisa_ssvc_decision"])
                    tree = cv["ssvc_decision_tree"]
                    self.assertEqual(tree["role"], "deployer")
                    self.assertEqual(tree["tree_id"], "certcc_deployer_1_0_0")
                    self.assertEqual(tree["human_impact_tree_id"], "certcc_human_impact_1_0_0")
                    self.assertEqual(tree["decision"], expected_decision)
                    self.assertEqual(
                        payload["standalone_mitigation_tempo"]["evidence_ref"],
                        "TICKET-99",
                    )

                    # 2. Text output (NEVER mislabels as CISA SSVC; displays Config Applied)
                    txt = _render_text(res)
                    self.assertNotIn("CISA SSVC", txt)
                    self.assertIn("CERT/CC SSVC DEPLOYER v1.0.0", txt)
                    self.assertIn(expected_decision, txt)
                    self.assertIn("Config Applied:", txt)
                    self.assertIn(str(cfg_file), txt)

                    # 3. Markdown output (NEVER mislabels as CISA SSVC / Tech / Mission Wellbeing)
                    md = _render_markdown(res)
                    self.assertNotIn("CISA SSVC", md)
                    self.assertNotIn("Tech=", md)
                    self.assertNotIn("Mission Wellbeing", md)
                    self.assertIn(f"**CERT/CC Deployer SSVC: `{expected_decision}`**", md)
                    self.assertIn("| **CERT/CC Deployer SSVC (v1.0.0)** |", md)
                    self.assertIn("Exposure=", md)
                    self.assertIn("Safety=", md)
                    self.assertIn("Mission=", md)
                    self.assertIn("Human Impact=", md)
                    self.assertIn("Coordinator Equivalent=", md)
                    self.assertIn("Config Applied:", md)
                    self.assertIn(str(cfg_file).replace("\\", "\\\\"), md)

                    # 4. SARIF output
                    sarif = assessment_to_sarif(res)
                    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
                    result = sarif["runs"][0]["results"][0]
                    self.assertNotIn("CISA SSVC", rule["fullDescription"]["text"])
                    self.assertNotIn("CISA SSVC", rule["help"]["text"])
                    self.assertNotIn("CISA SSVC", result["message"]["text"])
                    self.assertIn("CERT/CC Deployer SSVC v1.0.0", rule["fullDescription"]["text"])
                    self.assertIn("CERT/CC Deployer SSVC", result["message"]["text"])
                    self.assertIn("ssvc-role/deployer", rule["properties"]["tags"])
                    props = result["properties"]
                    self.assertEqual(props["ssvc_role"], "deployer")
                    self.assertEqual(props["ssvc_decision"], expected_decision)
                    self.assertIsNone(props["cisa_ssvc_decision"])
                    self.assertIn("mt_evidence_level", props)
                    self.assertEqual(props["mt_evidence_ref"], "TICKET-99")
                    self.assertEqual(props["config_applied"]["source_path"], str(cfg_file))

            # 5. Batch JSON, text, Markdown, HTML, and multi-result SARIF covering all 4 Deployer outcomes
            batch = BatchAssessment(
                source_format="json-list",
                target_repo="demo/deployer-app",
                total_raw_findings=4,
                assessments=assessments,
                skipped=[],
            )
            self.assertEqual(batch.ssvc_role, "deployer")
            self.assertIsNotNone(batch.config_applied)
            self.assertEqual(
                batch.ssvc_counts,
                {"IMMEDIATE": 1, "OUT-OF-CYCLE": 1, "SCHEDULED": 1, "DEFER": 1},
            )
            self.assertEqual(batch.urgent_count, 2)
            # 3 high-CVSS findings (SCHEDULED, OUT-OF-CYCLE, IMMEDIATE); 1 downgraded (SCHEDULED) -> 33.3%
            self.assertEqual(batch.noise_reduction_pct, 33.3)

            bdict = batch.to_dict()
            self.assertEqual(bdict["ssvc_role"], "deployer")
            self.assertEqual(bdict["config_applied"]["source_path"], str(cfg_file))
            self.assertEqual(
                bdict["summary"]["ssvc_counts"],
                {"IMMEDIATE": 1, "OUT-OF-CYCLE": 1, "SCHEDULED": 1, "DEFER": 1},
            )
            self.assertEqual(bdict["summary"]["urgent_count"], 2)

            btxt = _render_batch_text(batch)
            self.assertNotIn("CISA SSVC", btxt)
            self.assertIn("CERT/CC Deployer SSVC:", btxt)
            self.assertIn("IMMEDIATE=1", btxt)
            self.assertIn("OUT-OF-CYCLE=1", btxt)
            self.assertIn("SCHEDULED=1", btxt)
            self.assertIn("DEFER=1", btxt)
            self.assertIn("Config Applied:", btxt)

            bmd = _render_batch_markdown(batch)
            self.assertNotIn("CISA SSVC", bmd)
            self.assertIn("CERT/CC Deployer SSVC", bmd)
            self.assertIn("`IMMEDIATE`: `1`", bmd)
            self.assertIn("`OUT-OF-CYCLE`: `1`", bmd)
            self.assertIn("`SCHEDULED`: `1`", bmd)
            self.assertIn("`DEFER`: `1`", bmd)
            self.assertIn("Config Applied:", bmd)

            bhtml = render_batch_html(batch)
            self.assertNotIn("CISA SSVC", bhtml)
            self.assertNotIn("SSVC ACT", bhtml)
            self.assertNotIn("SSVC ATTEND", bhtml)
            self.assertIn("Deployer IMMEDIATE", bhtml)
            self.assertIn("Deployer OUT-OF-CYCLE", bhtml)
            self.assertIn('data-filter-ssvc="IMMEDIATE"', bhtml)
            self.assertIn('data-filter-ssvc="OUT-OF-CYCLE"', bhtml)
            self.assertIn('data-filter-ssvc="SCHEDULED"', bhtml)
            self.assertIn('data-filter-ssvc="DEFER"', bhtml)
            self.assertNotIn('data-filter-ssvc="ACT"', bhtml)
            self.assertIn("<th>CERT/CC Deployer SSVC</th>", bhtml)
            self.assertIn("Config Applied:", bhtml)
            self.assertIn(str(cfg_file), bhtml)
            self.assertIn("b-IMMEDIATE", bhtml)
            self.assertIn("b-OUT-OF-CYCLE", bhtml)
            self.assertIn("b-SCHEDULED", bhtml)
            self.assertIn("b-DEFER", bhtml)

            bsarif = assessments_to_sarif(assessments)
            self.assertEqual(len(bsarif["runs"][0]["results"]), 4)
            seen_decisions = {r["properties"]["ssvc_decision"] for r in bsarif["runs"][0]["results"]}
            self.assertEqual(seen_decisions, {"DEFER", "SCHEDULED", "OUT-OF-CYCLE", "IMMEDIATE"})
            for r in bsarif["runs"][0]["results"]:
                self.assertEqual(r["properties"]["ssvc_role"], "deployer")
                self.assertIsNone(r["properties"]["cisa_ssvc_decision"])
                self.assertNotIn("CISA SSVC", r["message"]["text"])

    def test_cli_precedence_and_new_flags_on_assess_and_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = tmp_path / "custom.toml"
            cfg.write_text(
                '[ssvc]\nrole = "deployer"\nexposure = "open"\nsafety_impact = "negligible"\nmission_impact = "mission_failure"\n',
                encoding="utf-8",
            )
            scanner_file = tmp_path / "findings.json"
            scanner_file.write_text(
                json.dumps([
                    {
                        "id": "FIND-1",
                        "cwe": "CWE-78",
                        "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    },
                    {
                        "id": "FIND-2",
                        "cwe": "CWE-400",
                        "cvss": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
                    },
                ]),
                encoding="utf-8",
            )

            # 1. `assess` without --ssvc-role inherits deployer from explicit --config
            buf1 = io.StringIO()
            with redirect_stdout(buf1):
                rc1 = cli_main([
                    "assess", "--repo", tmp, "--cwe", "CWE-78",
                    "--cvss", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    "--kev", "--config", str(cfg), "--offline", "--json",
                ])
            self.assertEqual(rc1, 0)
            p1 = json.loads(buf1.getvalue())
            self.assertEqual(p1["carver_v"]["ssvc_decision_tree"]["role"], "deployer")
            self.assertEqual(p1["carver_v"]["ssvc_decision"], "IMMEDIATE")
            self.assertIsNone(p1["carver_v"]["gov_cisa_ssvc_decision"])

            # 2. Explicit `--ssvc-role coordinator` MUST override `--config` (P0-1 CLI precedence!)
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main([
                    "assess", "--repo", tmp, "--cwe", "CWE-78",
                    "--cvss", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    "--kev", "--mission-tier", "hvasset",
                    "--ssvc-role", "coordinator",
                    "--config", str(cfg), "--offline", "--json",
                ])
            self.assertEqual(rc2, 0)
            p2 = json.loads(buf2.getvalue())
            self.assertEqual(p2["carver_v"]["ssvc_decision_tree"]["role"], "coordinator")
            self.assertEqual(p2["carver_v"]["ssvc_decision"], "ACT")
            self.assertEqual(p2["carver_v"]["gov_cisa_ssvc_decision"], "ACT")

            # 3. `assess` with --mission-impact, --strict-ssvc, --mt-evidence-level effectiveness-verified + --eta + --mt-evidence-ref
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                rc3 = cli_main([
                    "assess", "--repo", tmp, "--cwe", "CWE-78",
                    "--cvss", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    "--kev", "--ssvc-role", "deployer", "--ssvc-exposure", "open",
                    "--safety-impact", "negligible", "--mission-impact", "mission_failure",
                    "--strict-ssvc", "--mt-evidence-level", "effectiveness-verified",
                    "--mt-evidence-ref", "DRILL-2026-01", "--eta", "0.85",
                    "--offline", "--json",
                ])
            self.assertEqual(rc3, 0)
            p3 = json.loads(buf3.getvalue())
            self.assertEqual(p3["carver_v"]["ssvc_decision"], "IMMEDIATE")
            self.assertEqual(p3["standalone_mitigation_tempo"]["evidence_level"], "effectiveness-verified")
            self.assertEqual(p3["standalone_mitigation_tempo"]["evidence_ref"], "DRILL-2026-01")
            self.assertEqual(p3["delta_t"]["eta"], 0.85)

            # 4. `assess` with --strict-ssvc rejects unverified auto defaults cleanly (exit 1)
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_strict_fail = cli_main([
                    "assess", "--repo", tmp, "--cwe", "CWE-78", "--cvss", "8.8",
                    "--ssvc-role", "deployer", "--strict-ssvc", "--offline", "--json",
                ])
            self.assertEqual(rc_strict_fail, 1)

            # 5. `batch` inherits deployer from --config AND explicit `--ssvc-role coordinator` overrides --config
            b_dep = assess_batch_report(
                repo_target=tmp,
                report_path=str(scanner_file),
                config_path=str(cfg),
                offline=True,
            )
            self.assertEqual(b_dep.ssvc_role, "deployer")
            self.assertIsNotNone(b_dep.config_applied)
            self.assertIn("IMMEDIATE", b_dep.ssvc_counts)

            b_coord_override = assess_batch_report(
                repo_target=tmp,
                report_path=str(scanner_file),
                ssvc_role="coordinator",
                config_path=str(cfg),
                offline=True,
            )
            self.assertEqual(b_coord_override.ssvc_role, "coordinator")
            self.assertIn("ACT", b_coord_override.ssvc_counts)

            # 6. `batch` CLI markdown & html-out with deployer role
            html_out = tmp_path / "batch.html"
            b_md_buf = io.StringIO()
            with redirect_stdout(b_md_buf):
                rc_b = cli_main([
                    "batch", "--repo", tmp, "--from", str(scanner_file),
                    "--ssvc-role", "deployer", "--ssvc-exposure", "open",
                    "--safety-impact", "negligible", "--mission-impact", "mission_failure",
                    "--strict-ssvc", "--html-out", str(html_out),
                    "--offline", "--format", "markdown",
                ])
            self.assertEqual(rc_b, 0)
            self.assertNotIn("CISA SSVC", b_md_buf.getvalue())
            self.assertIn("CERT/CC Deployer SSVC", b_md_buf.getvalue())
            html_txt = html_out.read_text(encoding="utf-8")
            self.assertNotIn("CISA SSVC", html_txt)
            self.assertIn("Deployer IMMEDIATE", html_txt)

    def test_action_yml_deployer_inputs_security_and_execution(self) -> None:
        raw = ACTION_YML_PATH.read_text(encoding="utf-8")

        # 1. Verify all new inputs & env vars exist, ssvc-role defaults to ""
        for inp in (
            "ssvc-role:",
            "ssvc-exposure:",
            "safety-impact:",
            "mission-impact:",
            "strict-ssvc:",
            "tau-d-minutes:",
            "mt-evidence-level:",
            "mt-evidence-ref:",
            "eta:",
            "config:",
        ):
            self.assertIn(inp, raw)

        for env_var in (
            "INPUT_SSVC_ROLE: ${{ inputs.ssvc-role }}",
            "INPUT_SSVC_EXPOSURE: ${{ inputs.ssvc-exposure }}",
            "INPUT_SAFETY_IMPACT: ${{ inputs.safety-impact }}",
            "INPUT_MISSION_IMPACT: ${{ inputs.mission-impact }}",
            "INPUT_STRICT_SSVC: ${{ inputs.strict-ssvc }}",
            "INPUT_TAU_D_MINUTES: ${{ inputs.tau-d-minutes }}",
            "INPUT_MT_EVIDENCE_LEVEL: ${{ inputs.mt-evidence-level }}",
            "INPUT_MT_EVIDENCE_REF: ${{ inputs.mt-evidence-ref }}",
            "INPUT_ETA: ${{ inputs.eta }}",
            "INPUT_CONFIG: ${{ inputs.config }}",
        ):
            self.assertIn(env_var, raw)

        # Verify ssvc-role default is empty string (not hardcoded "coordinator")
        m_role = re.search(r"ssvc-role:\n(?:\s+.+\n){1,4}?\s+default:\s*\"\"", raw)
        self.assertIsNotNone(m_role, "action.yml ssvc-role default must be empty string \"\"")

        # Verify zero raw ${{ inputs.* }} interpolation inside run: blocks
        run_blocks = re.findall(r"run: \|\n(.*?)(?=\n    - name:|\Z)", raw, re.DOTALL)
        self.assertTrue(run_blocks)
        for blk in run_blocks:
            self.assertNotIn("${{ inputs.", blk)

        # 2. Execute extracted Python script from action.yml in Deployer single & batch modes
        script = _extract_action_python()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            runner_temp = tmp_path / "runner_temp"
            gh_out = tmp_path / "gh_output.txt"
            sarif_file = tmp_path / "deployer.sarif"
            cfg = tmp_path / "action-config.toml"
            cfg.write_text(
                '[ssvc]\nrole = "deployer"\n\n[tempo]\ntau_d_minutes = 45\nmt_evidence_ref = "OPS-7"\n',
                encoding="utf-8",
            )

            env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_WORKSPACE": str(tmp_path),
                "GITHUB_OUTPUT": str(gh_out),
                "INPUT_TARGET_REPO": str(tmp_path),
                "INPUT_CWE": "CWE-78",
                "INPUT_CVSS": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                "INPUT_KEV": "true",
                "INPUT_SSVC_ROLE": "",  # empty -> inherits deployer from INPUT_CONFIG!
                "INPUT_SSVC_EXPOSURE": "open",
                "INPUT_SAFETY_IMPACT": "negligible",
                "INPUT_MISSION_IMPACT": "mission_failure",
                "INPUT_STRICT_SSVC": "true",
                "INPUT_CONFIG": str(cfg),
                "INPUT_OFFLINE": "true",
                "INPUT_SARIF_FILE": "deployer.sarif",
                "INPUT_FAIL_ON_SSVC": "IMMEDIATE",
            }
            proc = subprocess.run(
                [sys.executable, "-c", script],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc.returncode, 2, f"Expected exit 2 (IMMEDIATE gate); stderr={proc.stderr}")
            self.assertNotIn("CISA SSVC", proc.stdout)
            self.assertIn("CERT/CC Deployer SSVC: `IMMEDIATE`", proc.stdout)
            self.assertIn("Config Applied:", proc.stdout)

            report = json.loads((runner_temp / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["schema_version"], "carver-v/1.1-draft")
            self.assertEqual(report["carver_v"]["ssvc_decision"], "IMMEDIATE")
            self.assertIsNone(report["carver_v"]["gov_cisa_ssvc_decision"])
            self.assertEqual(report["config_applied"]["source_path"], str(cfg))

            sarif_doc = json.loads(sarif_file.read_text(encoding="utf-8"))
            s_props = sarif_doc["runs"][0]["results"][0]["properties"]
            self.assertEqual(s_props["ssvc_role"], "deployer")
            self.assertEqual(s_props["ssvc_decision"], "IMMEDIATE")
            self.assertIsNone(s_props["cisa_ssvc_decision"])
            self.assertEqual(s_props["config_applied"]["source_path"], str(cfg))

            # Batch mode via action.yml
            scanner_file = tmp_path / "scan.json"
            scanner_file.write_text(
                json.dumps([
                    {
                        "id": "ACT-FIND-1",
                        "cwe": "CWE-78",
                        "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                    }
                ]),
                encoding="utf-8",
            )
            env_batch = {
                **env,
                "INPUT_SCANNER_REPORT": str(scanner_file),
                "INPUT_FAIL_ON_SSVC": "",
                "INPUT_SARIF_FILE": "batch-deployer.sarif",
            }
            proc_b = subprocess.run(
                [sys.executable, "-c", script],
                env=env_batch,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc_b.returncode, 0, f"Batch action failed: stdout={proc_b.stdout} stderr={proc_b.stderr}")
            self.assertNotIn("CISA SSVC", proc_b.stdout)
            self.assertIn("CERT/CC Deployer SSVC", proc_b.stdout)
            self.assertIn("Config Applied:", proc_b.stdout)
            brep = json.loads((runner_temp / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertEqual(brep["ssvc_role"], "deployer")
            self.assertEqual(brep["config_applied"]["source_path"], str(cfg))

    def test_ingest_deployer_rendering_manual_v11_and_empty_deployer_batch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            res = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-78",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:Y",
                ssvc_role="deployer",
                ssvc_exposure="open",
                safety_impact="negligible",
                mission_impact="mission_failure",
                in_kev=True,
                offline=True,
            )
            ing = IngestResult(
                submission_id="SUB-0001",
                external_ref="EXT-1",
                hierarchy=TargetHierarchy(company="acme", app="web", repo="acme/web", surface="/api"),
                chain_roles=["rce"],
                v1_report=res.to_dict(),
                pending_in_scope=1,
                fuse_threshold=5,
            )
            ing_txt = _render_ingest_text(ing, use_color=False)
            ing_md = _render_ingest_markdown(ing)
            self.assertIn("SSVC=IMMEDIATE", ing_txt)
            self.assertNotIn("SSVC=None", ing_txt)
            self.assertIn("SSVC **`IMMEDIATE`**", ing_md)
            self.assertNotIn("SSVC **`None`**", ing_md)

            # `manual --json` emits v1.1-draft + ssvc_decision + gov_cisa_ssvc_decision
            mbuf = io.StringIO()
            with redirect_stdout(mbuf):
                rc_m = cli_main([
                    "manual", "-C", "5", "-A", "5", "-R", "5", "-V", "5", "-E", "5", "-Rz", "5", "-MT", "4",
                    "--kev", "--json",
                ])
            self.assertEqual(rc_m, 0)
            mp = json.loads(mbuf.getvalue())
            self.assertEqual(mp["schema_version"], "carver-v/1.1-draft")
            self.assertEqual(mp["carver_v"]["ssvc_decision"], "ACT")
            self.assertEqual(mp["carver_v"]["gov_cisa_ssvc_decision"], "ACT")

            # Empty scanner report with explicit Deployer --config preserves ssvc_role & config_applied
            empty_scan = tmp_path / "empty.json"
            empty_scan.write_text("[]", encoding="utf-8")
            cfg = tmp_path / "dep.toml"
            cfg.write_text('[ssvc]\nrole = "deployer"\n', encoding="utf-8")
            b_empty = assess_batch_report(
                repo_target=tmp,
                report_path=str(empty_scan),
                config_path=str(cfg),
                offline=True,
            )
            self.assertEqual(b_empty.ssvc_role, "deployer")
            self.assertEqual(b_empty.config_applied["source_path"], str(cfg))
            self.assertEqual(
                b_empty.ssvc_counts,
                {"IMMEDIATE": 0, "OUT-OF-CYCLE": 0, "SCHEDULED": 0, "DEFER": 0},
            )


if __name__ == "__main__":
    unittest.main()
