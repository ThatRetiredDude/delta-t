"""v0.3.4 standards-conformance & parity tests:
1. Cell-for-cell diff of CISA Coordinator v2.0.3 (36/36), CERT/CC Deployer v1.0.0 (72/72),
   and CERT/CC Human Impact v1.0.0 (16/16) against vendored MIT-licensed CERTCC/SSVC JSON files.
2. 24 worked-example golden-input tests covering end-to-end flag -> SSVC decision & audit trail.
3. Cross-role --fail-on gate compatibility & deprecated deployer-legacy stderr warning.
4. scripts/sync_engine_data.py --check drift gate guaranteeing Python <-> Cloudflare engine_data.mjs parity.
"""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from delta_t import (
    CERTCC_DEPLOYER_TABLE,
    CERTCC_HUMAN_IMPACT_TABLE,
    CISA_SSVC_TABLE,
    SSVC_COORDINATOR_EQUIVALENT,
    SSVC_DECISION_RANK,
    SSVCInputs,
    assess_vulnerability,
    evaluate_human_impact,
)
from delta_t.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "ssvc"

_E_MAP = {"N": "none", "P": "poc", "A": "active"}
_A_MAP = {"N": "no", "Y": "yes"}
_TI_MAP = {"P": "partial", "T": "total"}
_MWI_MAP = {"L": "low", "M": "medium", "H": "high"}
_CISA_OUT_MAP = {"T": "TRACK", "T*": "TRACK*", "AT": "ATTEND", "AC": "ACT"}

_EXP_MAP = {"S": "small", "C": "controlled", "O": "open"}
_SI_MAP = {"N": "negligible", "M": "marginal", "R": "critical", "C": "catastrophic"}
_MI_MAP = {"D": "degraded", "MSC": "mef_support_crippled", "MEF": "mef_failure", "MF": "mission_failure"}
_HI_MAP = {"L": "low", "M": "medium", "H": "high", "VH": "very high"}
_DSOI_MAP = {"D": "DEFER", "S": "SCHEDULED", "O": "OUT-OF-CYCLE", "I": "IMMEDIATE"}


class TestV034SSVCConformance(unittest.TestCase):
    def test_cisa_coordinator_36_of_36_matches_vendored_certcc_json(self) -> None:
        raw = json.loads((FIXTURE_DIR / "cisa_coordinator_2_0_3.json").read_text(encoding="utf-8"))
        rows = raw["mapping"]
        self.assertEqual(len(rows), 36)
        self.assertEqual(len(CISA_SSVC_TABLE), 36)
        seen = set()
        for row in rows:
            key = (
                _E_MAP[row["ssvc:E:1.1.0"]],
                _A_MAP[row["ssvc:A:2.0.0"]],
                _TI_MAP[row["ssvc:TI:1.0.0"]],
                _MWI_MAP[row["ssvc:MWI:1.0.0"]],
            )
            expected = _CISA_OUT_MAP[row["cisa:CISA:1.1.0"]]
            seen.add(key)
            self.assertEqual(CISA_SSVC_TABLE[key], expected, f"Mismatch on Coordinator cell {key}")
            self.assertEqual(SSVCInputs(*key, role="coordinator").evaluate(), expected)
        self.assertEqual(len(seen), 36)

    def test_certcc_human_impact_16_of_16_matches_vendored_certcc_json(self) -> None:
        raw = json.loads((FIXTURE_DIR / "human_impact_1_0_0.json").read_text(encoding="utf-8"))
        rows = raw["mapping"]
        self.assertEqual(len(rows), 16)
        self.assertEqual(len(CERTCC_HUMAN_IMPACT_TABLE), 16)
        seen = set()
        for row in rows:
            si = _SI_MAP[row["ssvc:SI:2.0.1"]]
            mi = _MI_MAP[row["ssvc:MI:2.0.0"]]
            expected = _HI_MAP[row["ssvc:HI:2.0.2"]]
            seen.add((si, mi))
            self.assertEqual(CERTCC_HUMAN_IMPACT_TABLE[(si, mi)], expected, f"Mismatch on HI cell {(si, mi)}")
            self.assertEqual(evaluate_human_impact(si, mi), expected)
        self.assertEqual(len(seen), 16)

    def test_certcc_deployer_72_of_72_matches_vendored_certcc_json(self) -> None:
        raw = json.loads((FIXTURE_DIR / "deployer_patch_application_priority_1_0_0.json").read_text(encoding="utf-8"))
        rows = raw["mapping"]
        self.assertEqual(len(rows), 72)
        self.assertEqual(len(CERTCC_DEPLOYER_TABLE), 72)
        seen = set()
        for row in rows:
            key = (
                _E_MAP[row["ssvc:E:1.1.0"]],
                _EXP_MAP[row["ssvc:EXP:1.0.1"]],
                _A_MAP[row["ssvc:A:2.0.0"]],
                _HI_MAP[row["ssvc:HI:2.0.2"]],
            )
            expected = _DSOI_MAP[row["ssvc:DSOI:1.0.0"]]
            seen.add(key)
            self.assertEqual(CERTCC_DEPLOYER_TABLE[key], expected, f"Mismatch on Deployer cell {key}")
            self.assertEqual(
                SSVCInputs(
                    exploitation=key[0],
                    exposure=key[1],
                    automatable=key[2],
                    human_impact=key[3],
                    role="deployer",
                ).evaluate(),
                expected,
            )
        self.assertEqual(len(seen), 72)

    def test_golden_input_mapping_24_worked_examples(self) -> None:
        """24 end-to-end (flags -> expected SSVC inputs & decision) golden fixtures."""
        cvss_rce = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        cvss_local = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
        cvss_phys = "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        cvss_adj = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        cvss_v4_safety = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:P/AU:Y"
        cvss_v4_no_auto = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:N"
        cvss_low_xss = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"

        # Each case: (label, kwargs, expected_decision, expected_tree_subset)
        cases = [
            # 1-4: Exposure inference & conservative auth-internet -> open default
            ("internet -> open (none/prod)", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="prod", ssvc_role="deployer"), "SCHEDULED", {"exposure": "open", "human_impact": "low", "safety_impact": "negligible", "mission_impact": "mef_support_crippled"}),
            ("auth-internet conservative default -> open", dict(cwe="CWE-89", cvss=cvss_rce, exposure="auth-internet", mission_tier="prod", in_kev=True, ssvc_role="deployer"), "OUT-OF-CYCLE", {"exposure": "open", "exploitation": "active", "human_impact": "low"}),
            ("auth-internet explicit --ssvc-exposure controlled", dict(cwe="CWE-89", cvss=cvss_rce, exposure="auth-internet", ssvc_exposure="controlled", mission_tier="hvasset", safety_impact="critical", in_kev=True, ssvc_role="deployer"), "OUT-OF-CYCLE", {"exposure": "controlled", "human_impact": "high"}),
            ("airgapped -> small", dict(cwe="CWE-89", cvss=cvss_rce, exposure="airgapped", mission_tier="sandbox", ssvc_role="deployer"), "DEFER", {"exposure": "small", "human_impact": "low"}),
            # 5-8: CVSS Attack Vector overrides exposure conservatively
            ("AV:P -> small", dict(cwe="CWE-78", cvss=cvss_phys, exposure="internet", mission_tier="prod", ssvc_role="deployer"), "DEFER", {"exposure": "small"}),
            ("AV:L -> controlled", dict(cwe="CWE-78", cvss=cvss_local, exposure="internet", mission_tier="prod", ssvc_role="deployer"), "DEFER", {"exposure": "controlled", "automatable": "no"}),
            ("AV:A -> controlled", dict(cwe="CWE-78", cvss=cvss_adj, exposure="internet", mission_tier="prod", ssvc_role="deployer"), "DEFER", {"exposure": "controlled", "automatable": "no"}),
            ("internal -> controlled", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internal", mission_tier="hvasset", in_kev=True, ssvc_role="deployer"), "SCHEDULED", {"exposure": "controlled", "mission_impact": "mef_failure", "human_impact": "medium"}),
            # 9-14: Human Impact composite (Safety Impact x Mission Impact)
            ("hvasset alone does NOT become very high (SI=negligible, MI=mef_failure -> HI=medium)", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="hvasset", ssvc_role="deployer"), "SCHEDULED", {"safety_impact": "negligible", "mission_impact": "mef_failure", "human_impact": "medium"}),
            ("hvasset + SI=marginal -> HI=medium", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="hvasset", safety_impact="marginal", has_poc=True, ssvc_role="deployer"), "SCHEDULED", {"safety_impact": "marginal", "human_impact": "medium"}),
            ("hvasset + SI=critical + poc + auto + open -> OUT-OF-CYCLE", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="hvasset", safety_impact="critical", has_poc=True, ssvc_role="deployer"), "OUT-OF-CYCLE", {"safety_impact": "critical", "human_impact": "high"}),
            ("hvasset + SI=critical + KEV + auto + open -> IMMEDIATE", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="hvasset", safety_impact="critical", in_kev=True, ssvc_role="deployer"), "IMMEDIATE", {"human_impact": "high", "coordinator_equivalent": "ACT"}),
            ("sandbox + SI=catastrophic -> HI=very high (unexploited+open+auto -> OUT-OF-CYCLE)", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="sandbox", safety_impact="catastrophic", ssvc_role="deployer"), "OUT-OF-CYCLE", {"safety_impact": "catastrophic", "mission_impact": "degraded", "human_impact": "very high"}),
            ("prod + SI=catastrophic + KEV + open + no-auto -> IMMEDIATE", dict(cwe="CWE-89", cvss=cvss_v4_no_auto, exposure="internet", mission_tier="prod", safety_impact="catastrophic", in_kev=True, ssvc_role="deployer"), "IMMEDIATE", {"automatable": "no", "human_impact": "very high"}),
            # 15-18: CVSS v4.0 Safety S:P maps conservatively to critical (not catastrophic!)
            ("CVSS4 S:P + prod -> SI=critical, MI=mef_support_crippled -> HI=high", dict(cwe="CWE-78", cvss=cvss_v4_safety, exposure="internet", mission_tier="prod", ssvc_role="deployer"), "SCHEDULED", {"safety_impact": "critical", "human_impact": "high"}),
            ("CVSS4 S:P + sandbox -> SI=critical, MI=degraded -> HI=medium (not very high)", dict(cwe="CWE-78", cvss=cvss_v4_safety, exposure="internet", mission_tier="sandbox", ssvc_role="deployer"), "SCHEDULED", {"safety_impact": "critical", "human_impact": "medium"}),
            ("CVSS4 S:P + prod + KEV + open + AU:Y -> IMMEDIATE", dict(cwe="CWE-78", cvss=cvss_v4_safety, exposure="internet", mission_tier="prod", in_kev=True, ssvc_role="deployer"), "IMMEDIATE", {"safety_impact": "critical", "human_impact": "high", "automatable": "yes"}),
            ("Explicit safety_impact=minor overrides CVSS4 S:P to marginal", dict(cwe="CWE-78", cvss=cvss_v4_safety, exposure="internet", mission_tier="prod", safety_impact="minor", ssvc_role="deployer"), "SCHEDULED", {"safety_impact": "marginal", "human_impact": "low"}),
            # 19-22: Exploitation thresholds (KEV, PoC, EPSS >= 0.70, EPSS >= 0.15)
            ("EPSS 0.75 -> active under Deployer (open+auto+low -> OUT-OF-CYCLE)", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="prod", epss=0.75, ssvc_role="deployer"), "OUT-OF-CYCLE", {"exploitation": "active"}),
            ("EPSS 0.20 -> poc under Deployer (small+no-auto+low -> DEFER)", dict(cwe="CWE-79", cvss=cvss_low_xss, exposure="airgapped", mission_tier="sandbox", epss=0.20, ssvc_role="deployer"), "DEFER", {"exploitation": "poc", "exposure": "small", "automatable": "no"}),
            ("Coordinator KEV + hvasset -> ACT", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="hvasset", in_kev=True, ssvc_role="coordinator"), "ACT", {"tree_id": "cisa_coordinator_2_0_3"}),
            ("Coordinator low XSS + sandbox -> TRACK", dict(cwe="CWE-79", cvss=cvss_low_xss, exposure="internet", mission_tier="sandbox", ssvc_role="coordinator"), "TRACK", {"technical_impact": "partial", "mission_wellbeing": "low"}),
            # 23-24: Deprecated deployer-legacy compat & explicit audit trail presence
            ("deployer-legacy preserves 0.3.x 36-row table", dict(cwe="CWE-89", cvss=cvss_rce, exposure="internet", mission_tier="prod", has_poc=True, ssvc_role="deployer-legacy"), "ATTEND", {"tree_id": "legacy_deployer_0_3_x_deprecated", "deprecated": True}),
            ("deployer active + small + no-auto + high -> OUT-OF-CYCLE", dict(cwe="CWE-78", cvss=cvss_v4_no_auto, exposure="airgapped", mission_tier="hvasset", safety_impact="critical", in_kev=True, ssvc_role="deployer"), "OUT-OF-CYCLE", {"exposure": "small", "automatable": "no", "human_impact": "high"}),
        ]
        self.assertEqual(len(cases), 24)
        with tempfile.TemporaryDirectory() as td:
            for label, kwargs, expected_dec, expected_tree in cases:
                res = assess_vulnerability(repo_target=td, offline=True, **kwargs)
                self.assertEqual(res.carver_v.ssvc_decision, expected_dec, f"Failed decision for: {label}")
                tree = res.to_dict()["carver_v"]["ssvc_decision_tree"]
                for k, v in expected_tree.items():
                    self.assertEqual(tree.get(k), v, f"Failed tree[{k!r}] for: {label} (got {tree})")
                if kwargs.get("ssvc_role") == "deployer":
                    ssvc_rules = [e.rule_id for e in res.audit_trail.get("SSVC", [])]
                    self.assertIn("SSVC-HI-COMPOSITE", ssvc_rules, f"Missing SSVC audit trail for: {label}")

    def test_cross_role_fail_on_gate_and_legacy_deprecation_warning(self) -> None:
        self.assertEqual(SSVC_DECISION_RANK["IMMEDIATE"], SSVC_DECISION_RANK["ACT"])
        self.assertEqual(SSVC_DECISION_RANK["OUT-OF-CYCLE"], SSVC_DECISION_RANK["ATTEND"])
        self.assertEqual(SSVC_DECISION_RANK["SCHEDULED"], SSVC_DECISION_RANK["TRACK*"])
        self.assertEqual(SSVC_DECISION_RANK["DEFER"], SSVC_DECISION_RANK["TRACK"])
        self.assertEqual(SSVC_COORDINATOR_EQUIVALENT["IMMEDIATE"], "ACT")
        self.assertEqual(SSVC_COORDINATOR_EQUIVALENT["OUT-OF-CYCLE"], "ATTEND")
        self.assertEqual(SSVC_COORDINATOR_EQUIVALENT["SCHEDULED"], "TRACK*")
        self.assertEqual(SSVC_COORDINATOR_EQUIVALENT["DEFER"], "TRACK")

        with tempfile.TemporaryDirectory() as td:
            # Deployer IMMEDIATE must trip BOTH --fail-on IMMEDIATE and legacy --fail-on ACT (exit 2)
            for fail_verb in ("IMMEDIATE", "ACT", "OUT-OF-CYCLE", "ATTEND"):
                buf_out, buf_err = io.StringIO(), io.StringIO()
                with redirect_stdout(buf_out), redirect_stderr(buf_err):
                    rc = cli_main([
                        "assess", "--repo", td, "--offline",
                        "--cwe", "CWE-89",
                        "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "--exposure", "internet", "--mission-tier", "hvasset",
                        "--safety-impact", "critical", "--kev",
                        "--ssvc-role", "deployer",
                        "--fail-on", fail_verb, "--format", "json",
                    ])
                self.assertEqual(rc, 2, f"Expected exit 2 for --fail-on {fail_verb}")
                payload = json.loads(buf_out.getvalue())
                self.assertEqual(payload["carver_v"]["gov_cisa_ssvc_decision"], "IMMEDIATE")

            # Deployer SCHEDULED must NOT trip --fail-on ACT / IMMEDIATE (exit 0)
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = cli_main([
                    "assess", "--repo", td, "--offline",
                    "--cwe", "CWE-89",
                    "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "--exposure", "internet", "--mission-tier", "prod",
                    "--ssvc-role", "deployer",
                    "--fail-on", "ACT", "--format", "json",
                ])
            self.assertEqual(rc, 0)

            # deployer-legacy must emit explicit deprecation warning on stderr
            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = cli_main([
                    "assess", "--repo", td, "--offline",
                    "--cwe", "CWE-89",
                    "--cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "--ssvc-role", "deployer-legacy", "--format", "json",
                ])
            self.assertEqual(rc, 0)
            self.assertIn("deprecated", buf_err.getvalue().lower())
            self.assertIn("0.4.0", buf_err.getvalue())

    def test_sync_engine_data_check_passes_with_zero_drift(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "sync_engine_data.py"), "--check"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"engine_data.mjs out of sync!\n{proc.stderr}\n{proc.stdout}")
        self.assertIn("matches Python core tables exactly", proc.stdout)


if __name__ == "__main__":
    unittest.main()
