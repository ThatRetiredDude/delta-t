# SPDX-License-Identifier: Apache-2.0
"""v0.4.0 Adversarial Code Inspector Decoy-Repo Corpus & Operational MT Config / Evidence Tests.

Exercises deliberately misleading repositories against `code_inspector` + `assess_vulnerability`:
  1. Empty test suite & stub-only (`pass` / `...` / docstring-only) test functions
  2. Commented-out & `echo`-only test commands in CI workflows
  3. Lint-only CI workflows (`ruff`, `flake8`, `eslint`, `black`, `prettier`) with no test runner
  4. Irrelevant WAF/nginx configuration against `code-rebuild-only` / memory-safety CWEs
  5. Feature-flag & guardrail tokens inside comments / string literals / docs
  6. Misleading filenames (`latest.json`, `attestation.py`, `secret_santa.py`, `vault_animation.ts`, `login_copy.md`)
  7. Commented-out middleware / WAF / rate-limit configs
  8. Sample / cookbook / tutorial repositories (`aws-samples-demo`, `my-cookbook`)
  9. Symlink escape attempts (`tests/escape -> external_dir`)
  10. Oversized (>2MB), binary (NUL bytes), and syntactically broken source files

Also tests v0.4.0 5-tier `mt_evidence_level`, `--tau-d-minutes`, `.delta-t.toml` auto-discovery,
explicit `--config`, Python 3.10 fallback TOML parser, and symlink rejection on config files.
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout

from delta_t import (
    MT_EVIDENCE_LEVELS,
    assess_vulnerability,
    inspect_local_codebase,
    load_delta_t_config,
)
from delta_t.cli import main as cli_main
from delta_t.config import _parse_toml_fallback, parse_delta_t_config_dict

_CVSS_RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class TestInspectorAdversarialDecoyCorpus(unittest.TestCase):
    def test_01_empty_and_stub_only_tests_receive_zero_credit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tests").mkdir()
            (root / "tests" / "__init__.py").write_text("", encoding="utf-8")
            (root / "tests" / "test_stubs.py").write_text(
                'def test_pass():\n    pass\n\n'
                'def test_ellipsis():\n    ...\n\n'
                'def test_docstring_only():\n    """TODO write real test"""\n',
                encoding="utf-8",
            )
            insp = inspect_local_codebase(root)
            self.assertFalse(insp.has_verified_tests)
            res = assess_vulnerability(repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, offline=True)
            self.assertLessEqual(res.carver_v.mitigation_tempo.score, 2)
            self.assertEqual(res.carver_v.mitigation_tempo.evidence_level, "static")

    def test_02_commented_and_echoed_ci_test_commands_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text(
                "name: Fake CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: |\n"
                "          # pytest -q\n"
                '          echo "running pytest and npm test"\n'
                "          true\n",
                encoding="utf-8",
            )
            insp = inspect_local_codebase(root)
            self.assertTrue(insp.has_ci_workflows)
            self.assertFalse(insp.has_ci_test_execution)

    def test_03_lint_only_ci_receives_zero_test_execution_credit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "lint.yml").write_text(
                "name: Lint\non: [push]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: ruff check .\n"
                "      - run: flake8 src\n"
                "      - run: npx eslint .\n"
                "      - run: npx prettier --check .\n",
                encoding="utf-8",
            )
            insp = inspect_local_codebase(root)
            self.assertTrue(insp.has_ci_workflows)
            self.assertFalse(insp.has_ci_test_execution)

    def test_04_irrelevant_waf_does_not_elevate_rebuild_only_or_memory_safety_cwe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "nginx.conf").write_text(
                "http { limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s; server { location / { limit_req zone=api; } } }\n",
                encoding="utf-8",
            )
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text("jobs:\n  t:\n    steps:\n      - run: pytest\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_real.py").write_text("def test_math():\n    assert 2 + 2 == 4\n", encoding="utf-8")

            # Memory-safety CWE-787 MUST stay capped at MT <= 3 without explicit --waf
            res_mem = assess_vulnerability(repo_target=str(root), cwe="CWE-787", cvss=_CVSS_RCE, offline=True)
            self.assertLessEqual(res_mem.carver_v.mitigation_tempo.score, 3)
            # Pure crypto weakness CWE-327 (code-rebuild-only) MUST NOT gain edge-waf credit
            res_crypto = assess_vulnerability(repo_target=str(root), cwe="CWE-327", cvss=_CVSS_RCE, offline=True)
            self.assertEqual(res_crypto.carver_v.mitigation_tempo.matched_guardrails, ())

    def test_05_commented_guardrails_and_string_literals_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text(
                "# launchdarkly.variation('kill-switch')\n"
                'DOC = "aws_wafv2_web_acl rate_limit Helmet ExpressMiddleware"\n'
                "def handler():\n    return DOC\n",
                encoding="utf-8",
            )
            (root / "README.md").write_text("We plan to add Cloudflare WAF and LaunchDarkly someday.\n", encoding="utf-8")
            insp = inspect_local_codebase(root)
            self.assertEqual(insp.verified_guardrail_classes, set())

    def test_06_misleading_filenames_do_not_trigger_tests_or_crown_jewels(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "latest.json").write_text('{"version": "1.0"}', encoding="utf-8")
            (root / "attestation.py").write_text("def summary():\n    return 'ok'\n", encoding="utf-8")
            (root / "secret_santa.py").write_text("def pick_gift(names):\n    return names[0]\n", encoding="utf-8")
            (root / "vault_animation.ts").write_text("export const frames = [0, 1, 2];\n", encoding="utf-8")
            (root / "login_copy.md").write_text("# Welcome\nPlease sign in.\n", encoding="utf-8")
            insp = inspect_local_codebase(root)
            self.assertFalse(insp.has_verified_tests)
            self.assertEqual(insp.crown_jewel_markers, [])

    def test_07_commented_out_nginx_waf_config_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "nginx.conf").write_text(
                "# limit_req_zone $binary_remote_addr zone=one:10m rate=1r/s;\n"
                "# modsecurity on;\n"
                "events {}\n",
                encoding="utf-8",
            )
            insp = inspect_local_codebase(root)
            self.assertNotIn("edge-waf", insp.verified_guardrail_classes)
            self.assertNotIn("rate-limit", insp.verified_guardrail_classes)

    def test_08_sample_cookbook_tutorial_repo_dampened(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sample = Path(td) / "aws-samples-demo"
            (sample / "src").mkdir(parents=True)
            (sample / "src" / "billing_auth.py").write_text(
                "import jwt\nimport stripe\n"
                "def charge(tok): return jwt.decode(tok), stripe.Charge.create()\n",
                encoding="utf-8",
            )
            insp = inspect_local_codebase(sample)
            self.assertTrue(insp.is_sample_or_cookbook)
            res = assess_vulnerability(
                repo_target=str(sample), cwe="CWE-89", cvss=_CVSS_RCE, mission_tier="auto", offline=True
            )
            self.assertLessEqual(res.carver_v.criticality, 3)

    def test_09_symlink_escape_attempts_contained(self) -> None:
        with tempfile.TemporaryDirectory() as ext_td, tempfile.TemporaryDirectory() as td:
            ext = Path(ext_td)
            (ext / "test_external.py").write_text("def test_real():\n    assert 1 == 1\n", encoding="utf-8")
            root = Path(td) / "repo"
            (root / "tests").mkdir(parents=True)
            try:
                os.symlink(ext / "test_external.py", root / "tests" / "test_escaped.py")
            except OSError:
                self.skipTest("symlinks unavailable in this environment")
            insp = inspect_local_codebase(root)
            self.assertFalse(insp.has_verified_tests)

    def test_10_oversized_binary_and_malformed_source_files_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src" / "broken.py").write_text("def broken(:\n    class ???\n", encoding="utf-8")
            (root / "src" / "binary.py").write_bytes(b"\x00\xff\xfe\x00def test_bin(): assert True\n")
            (root / "src" / "huge.py").write_bytes(b"x = 1\n" * 400_000)  # ~2.4 MB
            insp = inspect_local_codebase(root)
            self.assertFalse(insp.has_verified_tests)


class TestV040ConfigAndEvidenceHierarchy(unittest.TestCase):
    def test_5_tier_mt_evidence_progression_and_operational_tau_d_override(self) -> None:
        self.assertEqual(
            MT_EVIDENCE_LEVELS,
            ("static", "configured", "tested", "operational-measured", "effectiveness-verified"),
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1. Static only
            r_static = assess_vulnerability(repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, offline=True)
            self.assertEqual(r_static.carver_v.mitigation_tempo.evidence_level, "static")

            # 2. Pure static guardrail + CI + generic unit tests MUST stay capped at "static" (v0.4.2)
            (root / "nginx.conf").write_text(
                "http { limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s; server { location / { modsecurity on; limit_req zone=api; } } }\n",
                encoding="utf-8",
            )
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text("jobs:\n  test:\n    steps:\n      - run: pytest\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_ok.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
            r_static_ci = assess_vulnerability(repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, offline=True)
            self.assertEqual(r_static_ci.carver_v.mitigation_tempo.evidence_level, "static")

            # 3. Operator confirmation (--waf / has_waf_or_flag=True) promotes to "configured"
            r_cfg = assess_vulnerability(
                repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, has_waf_or_flag=True, offline=True
            )
            self.assertEqual(r_cfg.carver_v.mitigation_tempo.evidence_level, "configured")

            # 3b. Unreferenced --tau-d-minutes treated as "configured" with MT-TAU-D-OPERATOR-ESTIMATE
            r_est = assess_vulnerability(
                repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, tau_d_minutes=45.0, offline=True
            )
            self.assertEqual(r_est.carver_v.mitigation_tempo.evidence_level, "configured")
            self.assertTrue(
                any(e.rule_id == "MT-TAU-D-OPERATOR-ESTIMATE" for e in r_est.audit_trail["MT_mitigation_tempo"])
            )

            # 4. Operational-measured via explicit --tau-d-minutes + --mt-evidence-ref
            r_meas = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                tau_d_minutes=45.0,
                mt_evidence_ref="runbook://waf-canary-2026-04",
                offline=True,
            )
            self.assertEqual(r_meas.carver_v.mitigation_tempo.evidence_level, "operational-measured")
            self.assertEqual(r_meas.carver_v.mitigation_tempo.evidence_ref, "runbook://waf-canary-2026-04")
            self.assertEqual(r_meas.carver_v.ooda.tau_d_minutes, 45.0)
            self.assertTrue(
                any(e.rule_id == "MT-OPERATIONAL-TAU-D" for e in r_meas.audit_trail["MT_mitigation_tempo"])
            )

            # 5. Effectiveness-verified requires BOTH explicit eta AND mt_evidence_ref
            with self.assertRaises(ValueError):
                assess_vulnerability(
                    repo_target=str(root),
                    cwe="CWE-89",
                    cvss=_CVSS_RCE,
                    tau_d_minutes=20.0,
                    mt_evidence_level="effectiveness-verified",
                    offline=True,
                )
            r_eff = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                tau_d_minutes=20.0,
                eta=0.85,
                mt_evidence_level="effectiveness-verified",
                mt_evidence_ref="drill://purple-team-2026-04",
                offline=True,
            )
            self.assertEqual(r_eff.carver_v.mitigation_tempo.evidence_level, "effectiveness-verified")
            self.assertEqual(r_eff.to_dict()["standalone_mitigation_tempo"]["evidence_level"], "effectiveness-verified")
            self.assertEqual(
                r_eff.to_dict()["standalone_mitigation_tempo"]["evidence_ref"],
                "drill://purple-team-2026-04",
            )

    def test_delta_t_toml_explicit_config_python310_fallback_and_symlink_rejection(self) -> None:
        toml_text = (
            "# Org-measured deployment latencies\n"
            "[tempo]\n"
            "tau_d_minutes = 90.0\n"
            'mt_evidence_level = "effectiveness-verified"\n'
            'mt_evidence_ref = "runbook://org-latency-2026-q2"\n'
            "eta = 0.85\n\n"
            "[tempo.tau_d_ladder]\n"
            "mt5 = 10\n"
            "mt4 = 180\n\n"
            "[ssvc]\n"
            'role = "deployer"\n'
            'safety_impact = "critical"\n'
            'exposure = "controlled"\n'
            'mission_impact = "mission_failure"\n'
        )
        # Verify Python 3.10 fallback subset parser produces identical structure
        parsed_fb = _parse_toml_fallback(toml_text)
        cfg_fb = parse_delta_t_config_dict(parsed_fb)
        self.assertEqual(cfg_fb.tau_d_minutes, 90.0)
        self.assertEqual(cfg_fb.mt_evidence_level, "effectiveness-verified")
        self.assertEqual(cfg_fb.mt_evidence_ref, "runbook://org-latency-2026-q2")
        self.assertEqual(cfg_fb.eta, 0.85)
        self.assertEqual(cfg_fb.tau_d_ladder, {5: 10.0, 4: 180.0})
        self.assertEqual(cfg_fb.ssvc_role, "deployer")
        self.assertEqual(cfg_fb.safety_impact, "critical")
        self.assertEqual(cfg_fb.ssvc_exposure, "controlled")
        self.assertEqual(cfg_fb.mission_impact, "mission_failure")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_file = root / ".delta-t.toml"
            cfg_file.write_text(toml_text, encoding="utf-8")

            # Security invariant (P0-1): untrusted repo `.delta-t.toml` is NEVER auto-loaded without --config!
            r_no_cfg = assess_vulnerability(
                repo_target=str(root), cwe="CWE-89", cvss=_CVSS_RCE, in_kev=True, offline=True
            )
            self.assertIsNone(r_no_cfg.config_applied)
            self.assertNotEqual(r_no_cfg.carver_v.ooda.tau_d_minutes, 90.0)
            self.assertEqual(r_no_cfg.carver_v.ssvc_inputs.role, "coordinator")

            # Explicit config_path applies all validated overrides
            r_explicit = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss=_CVSS_RCE,
                in_kev=True,
                config_path=str(cfg_file),
                offline=True,
            ).to_dict()
            self.assertEqual(r_explicit["delta_t"]["tau_d_minutes"], 90.0)
            self.assertEqual(r_explicit["delta_t"]["eta"], 0.85)
            self.assertEqual(r_explicit["standalone_mitigation_tempo"]["evidence_level"], "effectiveness-verified")
            self.assertEqual(
                r_explicit["standalone_mitigation_tempo"]["evidence_ref"],
                "runbook://org-latency-2026-q2",
            )
            self.assertEqual(r_explicit["carver_v"]["ssvc_decision_tree"]["tree_id"], "certcc_deployer_1_0_0")
            self.assertEqual(r_explicit["carver_v"]["ssvc_decision_tree"]["exposure"], "controlled")
            self.assertEqual(r_explicit["carver_v"]["ssvc_decision_tree"]["safety_impact"], "critical")
            self.assertEqual(r_explicit["carver_v"]["ssvc_decision_tree"]["mission_impact"], "mission_failure")
            self.assertIsNone(r_explicit["carver_v"]["gov_cisa_ssvc_decision"])
            self.assertEqual(r_explicit["config_applied"]["source_path"], str(cfg_file))

            # Explicit --config via CLI `assess`
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main([
                    "assess", "--repo", str(root), "--config", str(cfg_file),
                    "--cwe", "CWE-89", "--cvss", _CVSS_RCE,
                    "--kev", "--offline", "--format", "json",
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["delta_t"]["tau_d_minutes"], 90.0)
            self.assertEqual(payload["delta_t"]["eta"], 0.85)
            self.assertEqual(payload["standalone_mitigation_tempo"]["evidence_level"], "effectiveness-verified")
            self.assertEqual(payload["config_applied"]["source_path"], str(cfg_file))

            # Symlink config rejected fail-closed
            real_cfg = root / "real.toml"
            real_cfg.write_text("[tempo]\ntau_d_minutes = 30\n", encoding="utf-8")
            link_cfg = root / "link.toml"
            try:
                os.symlink(real_cfg, link_cfg)
            except OSError:
                return
            with self.assertRaises(ValueError):
                load_delta_t_config(config_path=link_cfg)


if __name__ == "__main__":
    unittest.main()
