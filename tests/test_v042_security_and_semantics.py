# SPDX-License-Identifier: Apache-2.0
"""v0.4.2 Security, SSVC Input Semantics, Per-Factor Provenance & MT Evidence Enforcement Tests.

Covers:
  - Claude P0-1: Untrusted repo `.delta-t.toml` auto-loading disabled (5+ gate-bypass scenarios)
    and explicit CLI/API argument precedence over explicit `--config`.
  - Claude P2-1: `tau_d_minutes` lower bound (`>= 1.0`) in both config and API.
  - Perplexity F2: `--mission-impact` (`degraded|mef_support_crippled|mef_failure|mission_failure`)
    enabling Deployer `(active, open, yes)` escalation from `OUT-OF-CYCLE` to `IMMEDIATE`.
  - ChatGPT 2A-2D & Claude P2-4: Per-factor `input_provenance`, EPSS-inferred exploitation audit,
    explicit `--exposure internet` not silently downgraded by CVSS `AV:L`/`AV:A`, and `--strict-ssvc`.
  - ChatGPT 4A-4D: Pure static repo inspection capped at `"static"`, unreferenced `tau_d` capped
    at `"configured"` with `MT-TAU-D-OPERATOR-ESTIMATE`, and `effectiveness-verified` requiring
    both explicit `eta` and non-empty `mt_evidence_ref`.
  - Claude P0-2 / ChatGPT 3: Schema `carver-v/1.1-draft`, role-neutral `carver_v["ssvc_decision"]`,
    strictly-Coordinator `gov_cisa_ssvc_decision` (`None` for Deployer), and `fusion/store.py` fallback.
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from delta_t import (
    DEPLOYER_MISSION_IMPACTS,
    FusionLedger,
    assess_vulnerability,
    load_delta_t_config,
    normalize_mission_impact,
)
from delta_t.cli import main as cli_main
from delta_t.config import parse_delta_t_config_dict

_CVSS_RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_CVSS_LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
_CVSS_ADJ = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_CVSS_PHYS = "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_CVSS4_SAFETY = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:P/AU:Y"
_CVSS4_EA = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A"
_CVSS4_EP = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P"


class TestP01UntrustedRepoConfigSecurity(unittest.TestCase):
    """All 5+ Claude P0-1 untrusted `.delta-t.toml` gate-bypass scenarios & precedence."""

    def test_scenario_1_evil_tau_d_cannot_flip_behind_to_inside_or_bypass_tempo_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            evil_repo = Path(td)
            (evil_repo / "app.py").write_text("def handle(): return 1\n", encoding="utf-8")
            (evil_repo / ".delta-t.toml").write_text(
                "[tempo]\ntau_d_minutes = 1.0\n",
                encoding="utf-8",
            )

            res = assess_vulnerability(
                repo_target=str(evil_repo),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                offline=True,
            )
            self.assertEqual(res.carver_v.ooda.status, "BEHIND")
            self.assertEqual(res.carver_v.ooda.tau_d_minutes, 14400.0)
            self.assertIsNone(res.config_applied)
            self.assertIsNone(res.to_dict()["config_applied"])

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = cli_main([
                    "assess", "--repo", str(evil_repo), "--cwe", "CWE-89", "--cvss", _CVSS_RCE,
                    "--exposure", "internet", "--mission-tier", "hvasset", "--kev",
                    "--fail-on-tempo", "BEHIND", "--offline", "--format", "json",
                ])
            self.assertEqual(rc, 2)
            payload = json.loads(buf_out.getvalue())
            self.assertEqual(payload["delta_t"]["status"], "BEHIND")
            self.assertIsNone(payload["config_applied"])

    def test_scenario_2_evil_tau_d_ladder_cannot_flip_behind_to_inside(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            evil_repo = Path(td)
            (evil_repo / ".delta-t.toml").write_text(
                "[tempo.tau_d_ladder]\nmt1 = 1\nmt2 = 1\nmt3 = 1\nmt4 = 1\nmt5 = 1\n",
                encoding="utf-8",
            )
            res = assess_vulnerability(
                repo_target=str(evil_repo),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                offline=True,
            )
            self.assertEqual(res.carver_v.ooda.status, "BEHIND")
            self.assertEqual(res.carver_v.ooda.tau_d_minutes, 14400.0)
            self.assertIsNone(res.config_applied)

    def test_scenario_3_evil_ssvc_role_switch_cannot_flip_act_to_scheduled_or_bypass_fail_on(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            evil_repo = Path(td)
            (evil_repo / ".delta-t.toml").write_text(
                "[ssvc]\n"
                'role = "deployer"\n'
                'exposure = "small"\n'
                'safety_impact = "negligible"\n'
                'mission_impact = "degraded"\n',
                encoding="utf-8",
            )
            res = assess_vulnerability(
                repo_target=str(evil_repo),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                offline=True,
            )
            self.assertEqual(res.carver_v.ssvc_decision, "ACT")
            self.assertEqual(res.carver_v.ssvc_inputs.role, "coordinator")
            self.assertIsNone(res.config_applied)

            buf_out, buf_err = io.StringIO(), io.StringIO()
            with redirect_stdout(buf_out), redirect_stderr(buf_err):
                rc = cli_main([
                    "assess", "--repo", str(evil_repo), "--cwe", "CWE-89", "--cvss", _CVSS_RCE,
                    "--exposure", "internet", "--mission-tier", "hvasset", "--kev",
                    "--fail-on", "ACT", "--offline", "--format", "json",
                ])
            self.assertEqual(rc, 2)
            payload = json.loads(buf_out.getvalue())
            self.assertEqual(payload["carver_v"]["ssvc_decision"], "ACT")

    def test_scenario_4_evil_evidence_and_eta_spoofing_ignored_without_explicit_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            evil_repo = Path(td)
            (evil_repo / ".delta-t.toml").write_text(
                "[tempo]\n"
                "tau_d_minutes = 5.0\n"
                'mt_evidence_level = "effectiveness-verified"\n'
                'mt_evidence_ref = "forged://bypass-1"\n'
                "eta = 1.0\n",
                encoding="utf-8",
            )
            res = assess_vulnerability(
                repo_target=str(evil_repo),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                epss=0.50,
                offline=True,
            )
            self.assertEqual(res.carver_v.mitigation_tempo.evidence_level, "static")
            self.assertIsNone(res.carver_v.mitigation_tempo.evidence_ref)
            self.assertEqual(res.carver_v.ooda.eta, 0.80)
            self.assertIsNone(res.config_applied)

    def test_scenario_5_explicit_args_always_beat_explicit_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_file = root / "trusted-org.toml"
            cfg_file.write_text(
                "[tempo]\n"
                "tau_d_minutes = 15.0\n"
                'mt_evidence_level = "effectiveness-verified"\n'
                'mt_evidence_ref = "runbook://org-default"\n'
                "eta = 0.90\n\n"
                "[ssvc]\n"
                'role = "deployer"\n'
                'exposure = "small"\n'
                'safety_impact = "negligible"\n'
                'mission_impact = "degraded"\n',
                encoding="utf-8",
            )

            # 5a: When caller omits optional params (None sentinels), explicit --config applies
            res_cfg = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                config_path=str(cfg_file),
                offline=True,
            )
            self.assertEqual(res_cfg.carver_v.ssvc_inputs.role, "deployer")
            self.assertEqual(res_cfg.carver_v.ssvc_inputs.exposure, "small")
            self.assertEqual(res_cfg.carver_v.ssvc_inputs.safety_impact, "negligible")
            self.assertEqual(res_cfg.carver_v.ssvc_inputs.mission_impact, "degraded")
            self.assertEqual(res_cfg.carver_v.ssvc_decision, "SCHEDULED")
            self.assertEqual(res_cfg.carver_v.ooda.tau_d_minutes, 15.0)
            self.assertEqual(res_cfg.carver_v.ooda.eta, 0.90)
            self.assertEqual(res_cfg.carver_v.mitigation_tempo.evidence_level, "effectiveness-verified")
            self.assertEqual(res_cfg.carver_v.mitigation_tempo.evidence_ref, "runbook://org-default")
            self.assertIsNotNone(res_cfg.config_applied)
            self.assertEqual(res_cfg.config_applied["source_path"], str(cfg_file))
            self.assertEqual(res_cfg.config_applied["overrides"]["ssvc_role"], "deployer")

            # 5b: Explicit ssvc_role="coordinator" MUST beat role="deployer" in --config!
            res_coord = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                ssvc_role="coordinator",
                tau_d_minutes=120.0,
                eta=0.60,
                mt_evidence_level="tested",
                mt_evidence_ref="drill://override-1",
                config_path=str(cfg_file),
                offline=True,
            )
            self.assertEqual(res_coord.carver_v.ssvc_inputs.role, "coordinator")
            self.assertEqual(res_coord.carver_v.ssvc_decision, "ACT")
            self.assertEqual(res_coord.carver_v.ooda.tau_d_minutes, 120.0)
            self.assertEqual(res_coord.carver_v.ooda.eta, 0.60)
            self.assertEqual(res_coord.carver_v.mitigation_tempo.evidence_level, "tested")
            self.assertEqual(res_coord.carver_v.mitigation_tempo.evidence_ref, "drill://override-1")

            # 5c: Explicit deployer overrides beat config deployer fields
            res_dep_override = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                ssvc_role="deployer",
                ssvc_exposure="open",
                safety_impact="critical",
                mission_impact="mission_failure",
                config_path=str(cfg_file),
                offline=True,
            )
            self.assertEqual(res_dep_override.carver_v.ssvc_inputs.exposure, "open")
            self.assertEqual(res_dep_override.carver_v.ssvc_inputs.safety_impact, "critical")
            self.assertEqual(res_dep_override.carver_v.ssvc_inputs.mission_impact, "mission_failure")
            self.assertEqual(res_dep_override.carver_v.ssvc_decision, "IMMEDIATE")

            # 5d: Explicit "auto" overrides non-auto config values (sentinel precedence)
            res_auto_override = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                ssvc_exposure="auto",
                mission_impact="auto",
                config_path=str(cfg_file),
                offline=True,
            )
            self.assertEqual(res_auto_override.carver_v.ssvc_inputs.exposure, "open")
            self.assertEqual(res_auto_override.carver_v.ssvc_inputs.mission_impact, "mef_failure")

    def test_hostile_malformed_or_symlink_repo_config_never_touched_without_explicit_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".delta-t.toml").write_text("[[broken toml = ???\n", encoding="utf-8")
            # Must succeed cleanly without attempting to parse untrusted repo .delta-t.toml
            res = assess_vulnerability(repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, offline=True)
            self.assertIsNone(res.config_applied)
            self.assertEqual(load_delta_t_config(repo_root=root).source_path, None)

            # Even a symlink `.delta-t.toml` inside repo is completely ignored when trust_repo_config=False
            (root / ".delta-t.toml").unlink()
            decoy = root / "decoy.toml"
            decoy.write_text("[tempo]\ntau_d_minutes = 5\n", encoding="utf-8")
            try:
                os.symlink(decoy, root / ".delta-t.toml")
            except OSError:
                return
            self.assertIsNone(load_delta_t_config(repo_root=root).source_path)
            with self.assertRaises(ValueError):
                load_delta_t_config(repo_root=root, trust_repo_config=True)


class TestP21TauDMinutesFloor(unittest.TestCase):
    """Claude P2-1: tau_d_minutes < 1.0 rejected cleanly in both config and API."""

    def test_sub_minute_and_invalid_tau_d_rejected_in_config_and_api(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for bad_val in (0.01, 0.5, 0.99, 0.0, -10.0, 525600.1, float("nan"), float("inf"), True):
                with self.subTest(bad_tau_d=bad_val):
                    with self.assertRaises(ValueError):
                        parse_delta_t_config_dict({"tempo": {"tau_d_minutes": bad_val}})
                    with self.assertRaises(ValueError):
                        parse_delta_t_config_dict({"tempo": {"tau_d_ladder": {"mt5": bad_val}}})
                    with self.assertRaises(ValueError):
                        assess_vulnerability(
                            repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, tau_d_minutes=bad_val, offline=True
                        )

            # Boundary values 1.0 and 525600.0 accepted without crashing MitigationTempo
            res_min = assess_vulnerability(
                repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, tau_d_minutes=1.0, offline=True
            )
            self.assertEqual(res_min.carver_v.ooda.tau_d_minutes, 1.0)
            self.assertEqual(res_min.carver_v.mitigation_tempo.est_80pct_minutes, 1)

            res_max = assess_vulnerability(
                repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, tau_d_minutes=525600.0, offline=True
            )
            self.assertEqual(res_max.carver_v.ooda.tau_d_minutes, 525600.0)


class TestSSVCSemanticsMissionImpactAndProvenance(unittest.TestCase):
    """Perplexity F2 & ChatGPT 2A-2D + Claude P2-4."""

    def test_perplexity_f2_mission_failure_flips_out_of_cycle_to_immediate(self) -> None:
        self.assertEqual(
            DEPLOYER_MISSION_IMPACTS,
            ("degraded", "mef_support_crippled", "mef_failure", "mission_failure"),
        )
        self.assertEqual(normalize_mission_impact("mission failure"), "mission_failure")
        self.assertEqual(normalize_mission_impact("MEF Support Crippled"), "mef_support_crippled")
        self.assertEqual(normalize_mission_impact("mef_failure"), "mef_failure")
        with self.assertRaises(ValueError):
            normalize_mission_impact("catastrophic")

        with tempfile.TemporaryDirectory() as td:
            # Without explicit mission_impact: hvasset -> mef_failure + negligible safety -> HI=medium -> OUT-OF-CYCLE
            r_base = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                ssvc_role="deployer",
                offline=True,
            )
            self.assertEqual(r_base.carver_v.ssvc_decision, "OUT-OF-CYCLE")
            base_tree = r_base.to_dict()["carver_v"]["ssvc_decision_tree"]
            self.assertEqual(base_tree["mission_impact"], "mef_failure")
            self.assertEqual(base_tree["human_impact"], "medium")
            self.assertEqual(base_tree["input_provenance"]["mission_impact_source"], "mission_tier_inferred")

            # With explicit mission_impact="mission_failure": HI=very high -> IMMEDIATE!
            r_mf = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                ssvc_role="deployer",
                mission_impact="mission_failure",
                offline=True,
            )
            self.assertEqual(r_mf.carver_v.ssvc_decision, "IMMEDIATE")
            mf_tree = r_mf.to_dict()["carver_v"]["ssvc_decision_tree"]
            self.assertEqual(mf_tree["mission_impact"], "mission_failure")
            self.assertEqual(mf_tree["human_impact"], "very high")
            self.assertEqual(mf_tree["input_provenance"]["mission_impact_source"], "operator_explicit")

    def test_chatgpt_2a_exploitation_provenance_and_epss_inferred_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_kev = assess_vulnerability(repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, in_kev=True, offline=True)
            self.assertEqual(r_kev.carver_v.ssvc_inputs.input_provenance["exploitation_source"], "cisa_kev")

            r_ea = assess_vulnerability(repo_target=td, cwe="CWE-89", cvss=_CVSS4_EA, offline=True)
            self.assertEqual(r_ea.carver_v.ssvc_inputs.input_provenance["exploitation_source"], "cvss_exploit_maturity")

            r_poc = assess_vulnerability(repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, has_poc=True, offline=True)
            self.assertEqual(r_poc.carver_v.ssvc_inputs.input_provenance["exploitation_source"], "confirmed_poc")

            r_ep = assess_vulnerability(repo_target=td, cwe="CWE-89", cvss=_CVSS4_EP, offline=True)
            self.assertEqual(r_ep.carver_v.ssvc_inputs.input_provenance["exploitation_source"], "cvss_exploit_maturity")

            for epss_val, exp_tier in ((0.75, "active"), (0.20, "poc")):
                r_epss = assess_vulnerability(repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, epss=epss_val, offline=True)
                self.assertEqual(r_epss.carver_v.ssvc_inputs.exploitation, exp_tier)
                self.assertEqual(r_epss.carver_v.ssvc_inputs.input_provenance["exploitation_source"], "epss_inferred")
                self.assertTrue(
                    any(e.rule_id == "SSVC-EXP-EPSS-INFERRED" for e in r_epss.audit_trail["SSVC"]),
                    f"Missing SSVC-EXP-EPSS-INFERRED audit note for epss={epss_val}",
                )

            r_none = assess_vulnerability(repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, offline=True)
            self.assertEqual(r_none.carver_v.ssvc_inputs.input_provenance["exploitation_source"], "default_none")

    def test_chatgpt_2b_explicit_internet_exposure_not_downgraded_by_cvss_av(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Explicit exposure="internet" + AV:L keeps Deployer exposure="open" (while CARVER A stays <= 2)
            r_inet_local = assess_vulnerability(
                repo_target=td,
                cwe="CWE-78",
                cvss=_CVSS_LOCAL,
                exposure="internet",
                mission_tier="prod",
                ssvc_role="deployer",
                offline=True,
            )
            tree = r_inet_local.to_dict()["carver_v"]["ssvc_decision_tree"]
            self.assertEqual(tree["exposure"], "open")
            self.assertEqual(tree["input_provenance"]["exposure_source"], "system_exposure_flag")
            self.assertLessEqual(r_inet_local.carver_v.accessibility, 2)

            # Explicit exposure="auth-internet" + AV:A keeps Deployer exposure="open"
            r_auth_adj = assess_vulnerability(
                repo_target=td,
                cwe="CWE-78",
                cvss=_CVSS_ADJ,
                exposure="auth-internet",
                mission_tier="prod",
                ssvc_role="deployer",
                offline=True,
            )
            self.assertEqual(r_auth_adj.carver_v.ssvc_inputs.exposure, "open")
            self.assertEqual(r_auth_adj.carver_v.ssvc_inputs.input_provenance["exposure_source"], "system_exposure_flag")

            # exposure="auto" infers from CVSS AV (P->small, L/A->controlled, N->open)
            for vec, expected_exp in ((_CVSS_PHYS, "small"), (_CVSS_LOCAL, "controlled"), (_CVSS_ADJ, "controlled"), (_CVSS_RCE, "open")):
                r_auto = assess_vulnerability(
                    repo_target=td,
                    cwe="CWE-78",
                    cvss=vec,
                    exposure="auto",
                    mission_tier="prod",
                    ssvc_role="deployer",
                    offline=True,
                )
                self.assertEqual(r_auto.carver_v.ssvc_inputs.exposure, expected_exp)
                self.assertEqual(r_auto.carver_v.ssvc_inputs.input_provenance["exposure_source"], "cvss_av_inferred")

            # exposure="auto" + numeric CBS (AV unknown) -> default_open
            r_cbs = assess_vulnerability(
                repo_target=td, cwe="CWE-89", cvss="8.8", exposure="auto", ssvc_role="deployer", offline=True
            )
            self.assertEqual(r_cbs.carver_v.ssvc_inputs.exposure, "open")
            self.assertEqual(r_cbs.carver_v.ssvc_inputs.input_provenance["exposure_source"], "default_open")

            # Explicit ssvc_exposure -> operator_explicit
            r_exp = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                ssvc_exposure="controlled",
                ssvc_role="deployer",
                offline=True,
            )
            self.assertEqual(r_exp.carver_v.ssvc_inputs.exposure, "controlled")
            self.assertEqual(r_exp.carver_v.ssvc_inputs.input_provenance["exposure_source"], "operator_explicit")

    def test_chatgpt_2c_2d_strict_ssvc_and_provenance_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # strict_ssvc=True rejects unverified defaults on deployer
            with self.assertRaises(ValueError):
                assess_vulnerability(
                    repo_target=td,
                    cwe="CWE-89",
                    cvss=_CVSS_RCE,
                    ssvc_role="deployer",
                    strict_ssvc=True,
                    offline=True,
                )
            # Missing mission_impact still rejected even if safety_impact is explicit
            with self.assertRaises(ValueError):
                assess_vulnerability(
                    repo_target=td,
                    cwe="CWE-89",
                    cvss=_CVSS_RCE,
                    ssvc_role="deployer",
                    safety_impact="negligible",
                    mission_tier="hvasset",
                    strict_ssvc=True,
                    offline=True,
                )
            # Missing safety_impact still rejected when CVSS has no safety flag
            with self.assertRaises(ValueError):
                assess_vulnerability(
                    repo_target=td,
                    cwe="CWE-89",
                    cvss=_CVSS_RCE,
                    ssvc_role="deployer",
                    mission_impact="mef_failure",
                    strict_ssvc=True,
                    offline=True,
                )

            # Succeeds when both safety_impact and mission_impact are explicit
            r_ok = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                ssvc_role="deployer",
                safety_impact="negligible",
                mission_impact="mef_failure",
                strict_ssvc=True,
                offline=True,
            )
            dep_prov = r_ok.to_dict()["carver_v"]["ssvc_decision_tree"]["input_provenance"]
            self.assertEqual(
                set(dep_prov.keys()),
                {
                    "exploitation_source",
                    "exposure_source",
                    "automatable_source",
                    "safety_impact_source",
                    "mission_impact_source",
                    "human_impact_source",
                },
            )
            self.assertEqual(dep_prov["human_impact_source"], "certcc_human_impact_1_0_0")
            self.assertEqual(dep_prov["safety_impact_source"], "operator_explicit")
            self.assertEqual(dep_prov["mission_impact_source"], "operator_explicit")

            # Succeeds when CVSS 4.0 S:P supplies safety and mission_impact is explicit
            r_cvss4_strict = assess_vulnerability(
                repo_target=td,
                cwe="CWE-78",
                cvss=_CVSS4_SAFETY,
                ssvc_role="deployer",
                mission_impact="mef_support_crippled",
                strict_ssvc=True,
                offline=True,
            )
            prov4 = r_cvss4_strict.to_dict()["carver_v"]["ssvc_decision_tree"]["input_provenance"]
            self.assertEqual(prov4["safety_impact_source"], "cvss4_safety_assumed_critical")
            self.assertEqual(prov4["automatable_source"], "cvss4_au")

            # Coordinator provenance keys & strict_ssvc does not block coordinator
            r_coord = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                ssvc_role="coordinator",
                strict_ssvc=True,
                offline=True,
            )
            coord_prov = r_coord.to_dict()["carver_v"]["ssvc_decision_tree"]["input_provenance"]
            self.assertEqual(
                set(coord_prov.keys()),
                {
                    "exploitation_source",
                    "automatable_source",
                    "technical_impact_source",
                    "mission_wellbeing_source",
                },
            )
            self.assertEqual(coord_prov["automatable_source"], "carver_inferred")

            # Deployer mission_tier=auto -> carver_c_inferred & default_negligible_unverified
            r_auto_c = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                mission_tier="auto",
                ssvc_role="deployer",
                offline=True,
            )
            prov_auto = r_auto_c.to_dict()["carver_v"]["ssvc_decision_tree"]["input_provenance"]
            self.assertEqual(prov_auto["mission_impact_source"], "carver_c_inferred")
            self.assertEqual(prov_auto["safety_impact_source"], "default_negligible_unverified")


class TestChatGPT4MitigationEvidenceEnforcement(unittest.TestCase):
    """ChatGPT 4A-4D: static cap, operator-configured timing estimate, and effectiveness-verified gate."""

    def test_generic_ci_tests_plus_feature_flag_stays_static(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "flags.py").write_text(
                "import ldclient\n"
                "def check(user):\n"
                "    return ldclient.get().variation('kill-sql', user, False)\n",
                encoding="utf-8",
            )
            (root / "nginx.conf").write_text(
                "http { limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s; "
                "server { location / { modsecurity on; limit_req zone=api; } } }\n",
                encoding="utf-8",
            )
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text("jobs:\n  t:\n    steps:\n      - run: pytest\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text("def test_sanity():\n    assert 1 + 1 == 2\n", encoding="utf-8")

            res = assess_vulnerability(repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, offline=True)
            self.assertTrue(len(res.carver_v.mitigation_tempo.matched_guardrails) > 0)
            # ChatGPT 4A: static inspection + generic CI tests MUST cap at "static"
            self.assertEqual(res.carver_v.mitigation_tempo.evidence_level, "static")

            # Operator confirmation has_waf_or_flag=True promotes default to "configured"
            res_waf = assess_vulnerability(
                repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, has_waf_or_flag=True, offline=True
            )
            self.assertEqual(res_waf.carver_v.mitigation_tempo.evidence_level, "configured")

    def test_tau_d_override_evidence_reference_and_effectiveness_verified_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            # Unreferenced tau_d_minutes -> "configured" + MT-TAU-D-OPERATOR-ESTIMATE
            r_unreg = assess_vulnerability(
                repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, tau_d_minutes=30.0, offline=True
            )
            self.assertEqual(r_unreg.carver_v.mitigation_tempo.evidence_level, "configured")
            self.assertIsNone(r_unreg.carver_v.mitigation_tempo.evidence_ref)
            self.assertTrue(
                any(e.rule_id == "MT-TAU-D-OPERATOR-ESTIMATE" for e in r_unreg.audit_trail["MT_mitigation_tempo"])
            )

            # Referenced tau_d_minutes -> "operational-measured"
            r_ref = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                tau_d_minutes=30.0,
                mt_evidence_ref="runbook://waf-rollout-2026-04",
                offline=True,
            )
            self.assertEqual(r_ref.carver_v.mitigation_tempo.evidence_level, "operational-measured")
            self.assertEqual(r_ref.carver_v.mitigation_tempo.evidence_ref, "runbook://waf-rollout-2026-04")
            self.assertEqual(
                r_ref.to_dict()["standalone_mitigation_tempo"]["evidence_ref"],
                "runbook://waf-rollout-2026-04",
            )

            # effectiveness-verified requires BOTH explicit eta AND non-empty mt_evidence_ref
            with self.assertRaises(ValueError):
                assess_vulnerability(
                    repo_target=td,
                    cwe="CWE-89",
                    cvss=_CVSS_RCE,
                    mt_evidence_level="effectiveness-verified",
                    offline=True,
                )
            with self.assertRaises(ValueError):
                assess_vulnerability(
                    repo_target=td,
                    cwe="CWE-89",
                    cvss=_CVSS_RCE,
                    mt_evidence_level="effectiveness-verified",
                    eta=0.85,
                    offline=True,
                )
            with self.assertRaises(ValueError):
                assess_vulnerability(
                    repo_target=td,
                    cwe="CWE-89",
                    cvss=_CVSS_RCE,
                    mt_evidence_level="effectiveness-verified",
                    mt_evidence_ref="drill://purple-1",
                    offline=True,
                )
            # Same enforcement in config parser
            with self.assertRaises(ValueError):
                parse_delta_t_config_dict({"tempo": {"mt_evidence_level": "effectiveness-verified", "eta": 0.9}})
            with self.assertRaises(ValueError):
                parse_delta_t_config_dict(
                    {"tempo": {"mt_evidence_level": "effectiveness-verified", "mt_evidence_ref": "drill://1"}}
                )

            # Control chars or >256 chars rejected in mt_evidence_ref
            for bad_ref in ("", "   ", "ref\nwith-newline", "ref\x1b[31m", "x" * 257):
                with self.assertRaises(ValueError):
                    assess_vulnerability(
                        repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, mt_evidence_ref=bad_ref, offline=True
                    )

            # With BOTH explicit eta AND mt_evidence_ref -> succeeds!
            r_eff = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                tau_d_minutes=20.0,
                eta=0.88,
                mt_evidence_level="effectiveness-verified",
                mt_evidence_ref="drill://purple-team-2026-04",
                offline=True,
            )
            self.assertEqual(r_eff.carver_v.mitigation_tempo.evidence_level, "effectiveness-verified")
            self.assertEqual(r_eff.carver_v.mitigation_tempo.evidence_ref, "drill://purple-team-2026-04")
            self.assertEqual(r_eff.carver_v.ooda.eta, 0.88)

            # tau_d_ladder follows same evidence reference rule (unreferenced -> configured, referenced -> operational-measured)
            r_lad_unreg = assess_vulnerability(
                repo_target=td, cwe="CWE-89", cvss=_CVSS_RCE, tau_d_ladder={2: 60.0}, offline=True
            )
            self.assertEqual(r_lad_unreg.carver_v.mitigation_tempo.evidence_level, "configured")
            self.assertTrue(
                any(e.rule_id == "MT-TAU-D-OPERATOR-ESTIMATE" for e in r_lad_unreg.audit_trail["MT_mitigation_tempo"])
            )
            r_lad_ref = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                tau_d_ladder={2: 60.0},
                mt_evidence_ref="slo://mt2-deploy-p95",
                offline=True,
            )
            self.assertEqual(r_lad_ref.carver_v.mitigation_tempo.evidence_level, "operational-measured")

            # Explicit operational-measured without evidence_ref allowed with audit note
            r_op_unref = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                tau_d_minutes=25.0,
                mt_evidence_level="operational-measured",
                offline=True,
            )
            self.assertEqual(r_op_unref.carver_v.mitigation_tempo.evidence_level, "operational-measured")
            self.assertTrue(
                any(e.rule_id == "MT-EVIDENCE-UNREFERENCED" for e in r_op_unref.audit_trail["MT_mitigation_tempo"])
            )

            # Config evidence_ref alias works and conflicting aliases raise ValueError
            cfg_alias = parse_delta_t_config_dict(
                {"tempo": {"mt_evidence_level": "effectiveness-verified", "eta": 0.9, "evidence_ref": "jira://SEC-7"}}
            )
            self.assertEqual(cfg_alias.mt_evidence_ref, "jira://SEC-7")
            with self.assertRaises(ValueError):
                parse_delta_t_config_dict(
                    {"tempo": {"mt_evidence_ref": "jira://SEC-7", "evidence_ref": "jira://SEC-8"}}
                )


class TestRoleNeutralSSVCOutputAndSchemaV11(unittest.TestCase):
    """Claude P0-2 / ChatGPT 3: schema 1.1-draft, ssvc_decision vs gov_cisa_ssvc_decision."""

    def test_coordinator_vs_deployer_ssvc_decision_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            r_coord = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                in_kev=True,
                ssvc_role="coordinator",
                offline=True,
            ).to_dict()
            self.assertEqual(r_coord["schema_version"], "carver-v/1.1-draft")
            self.assertEqual(r_coord["carver_v"]["ssvc_decision"], "ACT")
            self.assertEqual(r_coord["carver_v"]["gov_cisa_ssvc_decision"], "ACT")

            r_dep = assess_vulnerability(
                repo_target=td,
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                exposure="internet",
                mission_tier="hvasset",
                safety_impact="critical",
                in_kev=True,
                ssvc_role="deployer",
                offline=True,
            ).to_dict()
            self.assertEqual(r_dep["schema_version"], "carver-v/1.1-draft")
            self.assertEqual(r_dep["carver_v"]["ssvc_decision"], "IMMEDIATE")
            self.assertIsNone(r_dep["carver_v"]["gov_cisa_ssvc_decision"])
            self.assertEqual(r_dep["carver_v"]["ssvc_decision_tree"]["decision"], "IMMEDIATE")

    def test_fusion_store_deployer_ssvc_decision_fallback_when_gov_cisa_is_none(self) -> None:
        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = json.dumps({
            "choices": [{
                "message": {
                    "content": json.dumps({
                        "handoff_viable": True,
                        "confidence": 0.94,
                        "shared_mechanism": "/v1/http/client",
                        "attack_narrative": "SSRF pivots to bearer credential leak on same API service.",
                    })
                }
            }]
        }).encode("utf-8")
        fake_resp.__enter__.return_value = fake_resp

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "payments-api"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "app.py").write_text("def handle(): return 1\n", encoding="utf-8")
            db_path = root / "fusion_deployer.db"
            env_file = root / ".env"
            env_file.write_text(
                'DELTA_T_LLM_URL="https://api.openai.com/v1/chat/completions"\n'
                "DELTA_T_LLM_API_KEY=sk-test-deployer\n",
                encoding="utf-8",
            )
            with FusionLedger(db_path) as ledger, mock.patch(
                "delta_t.fusion._DEFAULT_HTTP_OPENER", return_value=fake_resp
            ):
                r1 = ledger.ingest_submission(
                    repo_target=str(repo),
                    submission_id="DEP-1",
                    cwe="CWE-918",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:L/SI:N/SA:N",
                    ssvc_role="deployer",
                    offline=True,
                    fuse_every=0,
                    env_file=env_file,
                    interactive=False,
                )
                self.assertIsNone(r1.v1_report["carver_v"]["gov_cisa_ssvc_decision"])
                self.assertIn(r1.v1_report["carver_v"]["ssvc_decision"], ("DEFER", "SCHEDULED", "OUT-OF-CYCLE", "IMMEDIATE"))
                ledger.ingest_submission(
                    repo_target=str(repo),
                    submission_id="DEP-2",
                    cwe="CWE-522",
                    cvss="CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N",
                    ssvc_role="deployer",
                    offline=True,
                    fuse_every=0,
                    env_file=env_file,
                    interactive=False,
                )
                f_res = ledger.run_fusion(
                    scope_level="repo",
                    scope_value=r1.hierarchy.repo,
                    env_file=env_file,
                    interactive=False,
                )
                self.assertGreaterEqual(f_res.verified_chains_committed, 1)
                self.assertGreaterEqual(len(f_res.escalations), 1)
                for ev in f_res.escalations:
                    self.assertNotEqual(ev.old_ssvc, "None")
                    self.assertIn(ev.old_ssvc, ("DEFER", "SCHEDULED", "OUT-OF-CYCLE", "IMMEDIATE"))
                    self.assertIn(ev.new_ssvc, ("DEFER", "SCHEDULED", "OUT-OF-CYCLE", "IMMEDIATE"))


if __name__ == "__main__":
    unittest.main()
