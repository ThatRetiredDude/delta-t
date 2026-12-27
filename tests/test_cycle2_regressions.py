"""Comprehensive Cycle 2 regression suite covering RT2-01..RT2-07 and SA2-01..SA2-05."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from delta_t.calculator import assess_vulnerability
from delta_t.cli import main as cli_main
from delta_t.code_inspector import (
    inspect_local_codebase,
    inspect_remote_tree_paths,
    inspect_workflow_content,
    parse_manifest_content,
)
from delta_t.cvss import parse_cvss
from delta_t.cwe import get_cwe_profile
from delta_t.sarif import assessment_to_sarif

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestCycle2RedTeamRegressions(unittest.TestCase):
    """Regressions for RT2-01 through RT2-07 (including RT-08 & REG-01)."""

    def test_rt2_01_rust_lifetimes_and_char_literals_preserve_remainder_of_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "jobs:\n  test:\n    steps:\n      - run: cargo test --all\n"
            )
            (root / "Cargo.toml").write_text('[package]\nname = "demo-crate"\nversion = "0.1.0"\n')
            (root / "src").mkdir()
            (root / "src" / "lib.rs").write_text(
                'pub const VERSION: &\'static str = "1.0";\n'
                "pub const SEP: char = '/';\n"
                "pub const NL: char = '\\n';\n"
                "pub const HEX: u8 = b'\\x7f';\n"
                "pub const UNI: char = '\\u{1F600}';\n"
                "pub fn route<'a>(x: &'a str) -> &'a str {\n"
                "    let _ = tower_governor::GovernorLayer;\n"
                "    let _ = launchdarkly::Client::new();\n"
                "    let _ = sqlx::query!(\"SELECT 1\");\n"
                "    let _ = ed25519::sign(x);\n"
                "    x\n"
                "}\n"
            )
            (root / "tests").mkdir()
            (root / "tests" / "smoke_test.rs").write_text(
                'const LABEL: &\'static str = "smoke";\n'
                "#[test]\n"
                "fn test_real() {\n"
                "    assert_eq!(2 + 2, 4);\n"
                "}\n"
            )

            insp = inspect_local_codebase(root)
            self.assertTrue(insp.has_verified_tests)
            self.assertIn("rate-limit", insp.verified_guardrail_classes)
            self.assertIn("feature-flag", insp.verified_guardrail_classes)
            self.assertIn("app-middleware", insp.verified_guardrail_classes)
            self.assertIn("crypto-keys", insp.crown_jewel_markers)

            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            self.assertEqual(res.carver_v.mitigation_tempo.score, 5)

    def test_rt2_02_rust_raw_strings_js_escaped_backticks_and_strict_import_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            # (a) Rust raw strings with embedded quotes and fake guardrails/tests/CJs
            (root / "src" / "raw.rs").write_text(
                'pub const DOC: &str = r#"Do not use " launchdarkly tower_governor sqlx::query '
                'stripe. aws_kms_key fedramp " in prod"#;\n'
                'pub const RAW2: &[u8] = br##"aws_wafv2_web_acl launchdarkly "# still inside"##;\n'
            )
            (root / "tests").mkdir()
            (root / "tests" / "fake_test.rs").write_text(
                'const EX: &str = r#"Ex: " #[test] fn fake() { let x = 1; } ""#;\n'
            )
            # (b) JS template literal with escaped backtick
            (root / "src" / "tpl.js").write_text(
                "const s = `Ex \\` launchdarkly express-rate-limit app.use( stripe. pyjwt aws_kms_key fedramp \\``;\n"
            )
            # (c) Arbitrary variable named `from` before string literal in JS and Go
            (root / "src" / "vars.js").write_text(
                'const msg = format(from, "launchdarkly stripe. pyjwt fedramp");\n'
            )
            (root / "src" / "vars.go").write_text(
                'package main\nfunc f(from string) string { return format(from, "launchdarkly stripe. pyjwt fedramp") }\n'
            )

            insp = inspect_local_codebase(root)
            self.assertFalse(insp.has_verified_tests)
            self.assertEqual(insp.verified_guardrail_classes, set())
            self.assertEqual(insp.crown_jewel_markers, [])

            # Legitimate JS require() & ESM import still recognized
            (root / "src" / "real.js").write_text('import rateLimit from "express-rate-limit";\n')
            insp_real = inspect_local_codebase(root)
            self.assertIn("rate-limit", insp_real.verified_guardrail_classes)

    def test_rt2_03_hcl_heredocs_and_yaml_block_scalars_and_unquoted_values_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "infra").mkdir()
            (root / "infra" / "vars.tf").write_text(
                'variable "readme" {\n'
                "  description = <<EOF\n"
                'resource "aws_wafv2_web_acl" "fake" {}\n'
                'resource "aws_kms_key" "fake" {}\n'
                'resource "aws_iam_role" "fake" {}\n'
                "EOF\n"
                "}\n"
                'variable "notes" {\n'
                "  default = <<-END_DOC\n"
                '    resource "aws_iam_policy" "fake" {}\n'
                "    fedramp\n"
                "  END_DOC\n"
                "}\n"
            )
            (root / "config").mkdir()
            (root / "config" / "meta.yaml").write_text(
                "description: |\n"
                "  kind: EnvoyFilter\n"
                "  kind: NetworkPolicy\n"
                "  aws_iam_role\n"
                "  fedramp\n"
                "summary: >-\n"
                "  kind: ExternalSecret\n"
                "  modsecurity\n"
                "custom_tag: modsecurity\n"
                "team_label: fedramp\n"
            )

            insp = inspect_local_codebase(root)
            self.assertEqual(insp.verified_guardrail_classes, set())
            self.assertEqual(insp.crown_jewel_markers, [])

            # Structural Kubernetes/Envoy YAML keys STILL detected
            (root / "config" / "real-istio.yaml").write_text(
                "apiVersion: security.istio.io/v1beta1\n"
                "kind: EnvoyFilter\n"
                "metadata:\n"
                "  name: envoy.filters.http.jwt_authn\n"
            )
            insp2 = inspect_local_codebase(root)
            self.assertIn("edge-waf", insp2.verified_guardrail_classes)
            self.assertIn("gateway-auth", insp2.verified_guardrail_classes)

    def test_rt2_04_and_rt08_ci_workflow_precision_and_make_ci(self) -> None:
        # False positives MUST be rejected
        false_workflows = [
            "jobs:\n  pr:\n    uses: hyperium/hyper/.github/workflows/pr-template-check.yml@master\n",
            "jobs:\n  pr:\n    uses: ./.github/workflows/check-pr-title.yml\n",
            "jobs:\n  lint:\n    uses: ./.github/workflows/lint-check.yml\n",
            "jobs:\n  s:\n    steps:\n      - run: grep pytest README.md\n",
            "jobs:\n  s:\n    steps:\n      - run: true pytest\n",
            "jobs:\n  s:\n    steps:\n      - run: if false; then pytest; fi\n",
            "jobs:\n  s:\n    steps:\n      - run: |\n          if false\n          then\n            pytest\n          fi\n",
            "jobs:\n  s:\n    steps:\n      - run: env FOO=pytest true\n",
            "jobs:\n  s:\n    steps:\n      - run: false && pytest\n",
            "jobs:\n  s:\n    steps:\n      - run: uv run --group pytest true\n",
            "jobs:\n  s:\n    steps:\n      - run: uv run --group=pytest true\n",
            "jobs:\n  s:\n    steps:\n      - run: env -u pytest true\n",
        ]
        for wf in false_workflows:
            test_hit, _ = inspect_workflow_content(wf)
            self.assertIsNone(test_hit, f"False positive CI test credit for:\n{wf}")

        # Legitimate commands (including psf/requests `make ci` and pallets/flask `uv run ... tox run`) MUST pass
        true_workflows = [
            "jobs:\n  t:\n    steps:\n      - run: |\n          make ci\n",
            "jobs:\n  t:\n    steps:\n      - run: uv run --locked --no-default-groups --group dev tox run\n",
            "jobs:\n  t:\n    steps:\n      - run: poetry run --no-ansi pytest\n",
            "jobs:\n  t:\n    steps:\n      - run: xvfb-run -a npm test\n",
            "jobs:\n  t:\n    steps:\n      - run: xvfb-run -s \"-screen 0 1024x768x24\" pytest\n",
            "jobs:\n  t:\n    steps:\n      - run: timeout -k 5 60 pytest -q\n",
            "jobs:\n  t:\n    steps:\n      - run: FOO=1 env BAR=2 pytest -q\n",
            "jobs:\n  t:\n    steps:\n      - run: poetry run pytest\n",
            "jobs:\n  t:\n    steps:\n      - run: make -j4 check\n",
            "jobs:\n  t:\n    uses: apache/logging-parent/.github/workflows/build-reusable.yaml@main\n",
        ]
        for wf in true_workflows:
            test_hit, _ = inspect_workflow_content(wf)
            self.assertIsNotNone(test_hit, f"Expected CI test match for:\n{wf}")

    def test_rt2_05_python_ast_stub_tests_const_folding_and_unused_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "jobs:\n  test:\n    steps:\n      - run: pytest\n"
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_stubs.py").write_text(
                "def test_const_expr():\n    1\n\n"
                "def test_always_true():\n    assert True\n\n"
                "def test_always_one():\n    assert 1\n\n"
                "def test_not_false():\n    assert not False\n"
            )
            (root / "src").mkdir()
            (root / "src" / "dead_and_unused.py").write_text(
                "import ldclient\n"
                "import stripe\n"
                "if 1 == 2:\n"
                "    import slowapi\n"
                "    slowapi.Limiter()\n"
                "if 'a' == 'b':\n"
                "    import hvac\n"
                "    hvac.Client()\n"
            )

            insp = inspect_local_codebase(root)
            self.assertFalse(insp.has_verified_tests)
            self.assertEqual(insp.verified_guardrail_classes, set())
            self.assertEqual(insp.crown_jewel_markers, [])

            # Live referenced aliased import & real test assertion ARE credited
            (root / "src" / "live.py").write_text(
                "import ldclient as ld\n"
                "def enabled():\n"
                "    return ld.get().variation('flag', {}, False)\n"
            )
            (root / "tests" / "test_real.py").write_text(
                "from src.live import enabled\n"
                "def test_enabled():\n"
                "    assert enabled() is False\n"
            )
            insp_live = inspect_local_codebase(root)
            self.assertTrue(insp_live.has_verified_tests)
            self.assertIn("feature-flag", insp_live.verified_guardrail_classes)

    def test_rt2_06_and_reg01_wrangler_json_and_manifest_scoping(self) -> None:
        # (a) Local wrangler.json & wrangler.jsonc
        for wname, body in [
            ("wrangler.json", '{"name": "w", "main": "src/index.ts", "compatibility_date": "2024-01-01"}\n'),
            ("wrangler.jsonc", '// worker config\n{"name": "w", /* entry */ "main": "src/index.ts",}\n'),
        ]:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / wname).write_text(body)
                insp = inspect_local_codebase(root)
                self.assertIn("edge-waf", insp.verified_guardrail_classes, f"{wname} failed edge-waf detection")
                self.assertEqual(insp.detected_archetype, "service", f"{wname} failed service archetype")

        # (a-remote) Remote wrangler.json
        rem = inspect_remote_tree_paths(["wrangler.json", "src/index.ts"])
        self.assertIn("edge-waf", rem.verified_guardrail_classes)
        self.assertEqual(rem.detected_archetype, "service")

        # (b) pyproject.toml scopes name strictly to [project] / [tool.poetry]
        pkg_py, is_lib, _, _ = parse_manifest_content(
            "pyproject.toml",
            '[tool.custom]\nname = "wrong"\n\n[project]\nname = "real-pkg"\n',
        )
        self.assertEqual(pkg_py, ("pypi", "real-pkg"))
        self.assertTrue(is_lib)

        # (c) Cargo.toml scopes name strictly to [package] (ignores [workspace] and [[example]])
        pkg_rs, is_lib_rs, _, _ = parse_manifest_content(
            "Cargo.toml",
            '[workspace]\nmembers = ["a"]\n\n[[example]]\nname = "demo"\n',
        )
        self.assertIsNone(pkg_rs)
        self.assertFalse(is_lib_rs)

        pkg_rs_real, _, _, _ = parse_manifest_content(
            "Cargo.toml",
            '[[example]]\nname = "demo"\n\n[package]\nname = "real-crate"\n',
        )
        self.assertEqual(pkg_rs_real, ("cargo", "real-crate"))

        # (d) package.json ignores devDependencies for is_svc
        pkg_js, is_lib_js, _, is_svc_js = parse_manifest_content(
            "package.json",
            json.dumps({
                "name": "my-util-lib",
                "main": "dist/index.js",
                "devDependencies": {"express": "^4.19.0", "next": "^14.0.0"},
            }),
        )
        self.assertEqual(pkg_js, ("npm", "my-util-lib"))
        self.assertTrue(is_lib_js)
        self.assertFalse(is_svc_js)

    def test_rt2_07_cwe506_cataloged_and_remote_non_test_helpers_excluded(self) -> None:
        # CWE-506 cataloged as supply-chain code-rebuild-only
        prof = get_cwe_profile("CWE-506")
        self.assertEqual(prof.cwe_id, "CWE-506")
        self.assertEqual(prof.family, "supply-chain")
        self.assertEqual(prof.recuperability_floor, 5)
        self.assertEqual(prof.weaponization_prior, 4)
        self.assertEqual(prof.effect_floor, 5)
        self.assertEqual(prof.guardrail_classes, ("code-rebuild-only",))
        self.assertNotIn("feature-flag", prof.fast_guardrail_hint.lower())

        # CWE-506 caps MT <= 3 even with CI + tests
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text("jobs:\n  t:\n    steps:\n      - run: ctest\n")
            (root / "tests").mkdir()
            (root / "tests" / "test_ok.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n")
            res = assess_vulnerability(
                repo_target=str(root),
                cwe="CWE-506",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                offline=True,
            )
            self.assertLessEqual(res.carver_v.mitigation_tempo.score, 3)

        # Remote __init__.py / conftest.py / compat.py / helpers.py NOT credited as tests
        rem_only_helpers = inspect_remote_tree_paths([
            "tests/__init__.py",
            "tests/conftest.py",
            "tests/compat.py",
            "tests/helpers.py",
            "src/app.py",
        ])
        self.assertFalse(rem_only_helpers.has_verified_tests)
        self.assertEqual(rem_only_helpers.test_evidence, [])

        rem_with_real = inspect_remote_tree_paths([
            "tests/__init__.py",
            "tests/conftest.py",
            "tests/test_requests.py",
        ])
        self.assertTrue(rem_with_real.has_verified_tests)
        self.assertEqual(rem_with_real.test_evidence, ["tests/test_requests.py (remote path)"])


class TestCycle2SpecAuditRegressions(unittest.TestCase):
    """Regressions for SA2-01 through SA2-05."""

    def test_sa2_01_cvss30_roundup_no_float_overshoot(self) -> None:
        cases = [
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/RC:U", 10.0, 9.2),
            ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/CR:H/IR:H/AR:H/RC:U", 10.0, 9.2),
            ("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N/RC:U", 5.0, 4.6),
            ("CVSS:3.0/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N/RC:U", 2.5, 2.3),
        ]
        for vec, want_base, want_eff in cases:
            p = parse_cvss(vec)
            self.assertEqual(p.base_score, want_base, f"Base mismatch for {vec}")
            self.assertEqual(p.effective_score, want_eff, f"Effective mismatch for {vec}: got {p.effective_score}")

    def test_sa2_02_action_fail_closed_booleans_stale_summary_and_slurp(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("--paginate --slurp", action_text)
        self.assertNotIn("| head -n 1 || true", action_text)
        self.assertIn('python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"', action_text)
        run_action = REPO_ROOT / "scripts" / "run_action.py"
        self.assertTrue(run_action.is_file())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            runner_temp = tmp_path / "runner_temp"
            runner_temp.mkdir()
            stale_summary = runner_temp / "delta-t-summary.md"
            stale_summary.write_text("STALE SUMMARY FROM PRIOR RUN\n", encoding="utf-8")

            base_env = {
                **os.environ,
                "PYTHONPATH": str(REPO_ROOT / "src"),
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "RUNNER_TEMP": str(runner_temp),
                "INPUT_TARGET_REPO": tmp,
                "INPUT_CWE": "CWE-89",
                "INPUT_CVSS": "8.8",
                "INPUT_OFFLINE": "yes",  # invalid boolean MUST fail closed AND unlink stale summary!
                "INPUT_MT_ONLY": "false",
            }
            proc_offline = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env=base_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc_offline.returncode, 1)
            self.assertIn("Invalid boolean for INPUT_OFFLINE", proc_offline.stdout)
            self.assertFalse(stale_summary.exists(), "Stale delta-t-summary.md MUST be unlinked before validation")

            # Also verify INPUT_MT_ONLY fails closed on "1"
            stale_summary.write_text("STALE 2\n", encoding="utf-8")
            env_mt = {**base_env, "INPUT_OFFLINE": "true", "INPUT_MT_ONLY": "1"}
            proc_mt = subprocess.run(
                [sys.executable, "-S", str(run_action)],
                env=env_mt,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc_mt.returncode, 1)
            self.assertIn("Invalid boolean for INPUT_MT_ONLY", proc_mt.stdout)
            self.assertFalse(stale_summary.exists())

    def test_sa2_03_sarif_candidate_validation_and_nested_file_walk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Nested-only subtree (no top-level file under apps/api/)
            nested = root / "apps" / "api" / "src"
            nested.mkdir(parents=True)
            (nested / "main.py").write_text("def handle(): return 1\n")

            res = assess_vulnerability(
                repo_target=str(root),
                subpath="apps/api",
                cwe="CWE-89",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                offline=True,
            )
            # Inject bogus '.' and '..' crown-jewel evidence to verify operator precedence & dot guard
            res.repo.inspection.crown_jewel_evidence["auth-identity"] = [". (x)", ".. (y)"]

            sarif = assessment_to_sarif(res)
            phys = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            self.assertEqual(phys["artifactLocation"]["uri"], "apps/api/src/main.py")
            self.assertEqual(phys["region"]["startLine"], 1)

    def test_sa2_04_cvss3_and_cvss4_pure_availability_subsequent_parity(self) -> None:
        p3 = parse_cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H")
        p4 = parse_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:H")
        self.assertFalse(p3.subsequent_high)
        self.assertFalse(p4.subsequent_high)

        # Safety impact MSA:S still sets subsequent_high=True
        p4_safety = parse_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:H/MSA:S")
        self.assertTrue(p4_safety.subsequent_high)
        self.assertTrue(p4_safety.safety_impact)

        with tempfile.TemporaryDirectory() as tmp:
            r3 = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-400",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H",
                offline=True,
            )
            r4 = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-400",
                cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:H",
                offline=True,
            )
            self.assertEqual(r3.carver_v.ssvc_inputs.technical_impact, "partial")
            self.assertEqual(r4.carver_v.ssvc_inputs.technical_impact, "partial")
            self.assertEqual(r3.carver_v.effect, r4.carver_v.effect)

    def test_sa2_05_trailing_mt_only_no_negative_zero_and_readme_contested_band(self) -> None:
        # Non-trailing /MT: rejected
        for bad in (
            "MT:3/CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/MT:3/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "MT:3",
        ):
            with self.assertRaises(ValueError, msg=f"Expected ValueError for non-trailing MT in {bad!r}"):
                parse_cvss(bad)

        # Zero survival reduction formatted as 0.0% (never -0.0%) in text and markdown
        with tempfile.TemporaryDirectory() as tmp:
            for epss_str in ("0.0", "1.0"):
                for fmt in ("text", "markdown"):
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        rc = cli_main([
                            "assess", "--repo", tmp, "--cwe", "CWE-89", "--cvss", "8.8",
                            "--epss", epss_str, "--offline", "--format", fmt,
                        ])
                    self.assertEqual(rc, 0)
                    out = buf.getvalue()
                    self.assertNotIn("-0.0%", out, f"Found '-0.0%' in {fmt} output for epss={epss_str}")
                    self.assertIn("0.0%", out)

        # Schema mt_overlay pattern validates manual --json output strictly
        schema = json.loads((REPO_ROOT / "schemas" / "carver-v-1.0.schema.json").read_text(encoding="utf-8"))
        ov_pat = schema["properties"]["standalone_mitigation_tempo"]["properties"]["mt_overlay"]["pattern"]
        man_buf = io.StringIO()
        with redirect_stdout(man_buf):
            rc = cli_main(["manual", "-C", "5", "-A", "5", "-R", "5", "-V", "5", "-E", "5", "-Rz", "5", "-MT", "5", "--json"])
        self.assertEqual(rc, 0)
        man_data = json.loads(man_buf.getvalue())
        self.assertRegex(man_data["standalone_mitigation_tempo"]["mt_overlay"], ov_pat)

        # README.md includes CONTESTED band and preserves user tagline & screenshot
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("CONTESTED", readme)
        self.assertIn("0.67", readme)
        self.assertIn("two very different kinds of assholes: legacy compliance triage and warfighter tempo.", readme)
        self.assertIn("assets/delta-t-demo.png", readme)

    def test_startup_banner_and_as_is_boilerplate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Default text output shows centered ASCII Δt banner + OODA + Apache-2.0 AS-IS notice
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["assess", "--repo", tmp, "--cwe", "CWE-89", "--cvss", "8.8", "--offline"])
            self.assertEqual(rc, 0)
            txt = buf.getvalue()
            self.assertIn(r"/________\   \__|", txt)
            self.assertIn("Observe | Orient | Decide | Act", txt)
            self.assertIn("Apache-2.0 License by @ThatRetiredDude", txt)
            self.assertIn('"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF', txt)

            # --no-banner suppresses banner in text output
            buf_nb = io.StringIO()
            with redirect_stdout(buf_nb):
                rc_nb = cli_main(["assess", "--repo", tmp, "--cwe", "CWE-89", "--cvss", "8.8", "--offline", "--no-banner"])
            self.assertEqual(rc_nb, 0)
            self.assertNotIn("Observe | Orient | Decide | Act", buf_nb.getvalue())

            # Machine-readable outputs (json, sarif, markdown) never include the ASCII banner
            for fmt in ("json", "sarif", "markdown"):
                mbuf = io.StringIO()
                with redirect_stdout(mbuf):
                    mrc = cli_main(["assess", "--repo", tmp, "--cwe", "CWE-89", "--cvss", "8.8", "--offline", "--format", fmt])
                self.assertEqual(mrc, 0)
                mout = mbuf.getvalue()
                self.assertNotIn("Observe | Orient | Decide | Act", mout)
                if fmt in ("json", "sarif"):
                    json.loads(mout)

        # Repo files carry official Apache-2.0 AS-IS boilerplate
        for rel in ("LICENSE", "NOTICE", "README.md", "src/delta_t/__init__.py"):
            content = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND", content, f"Missing AS-IS boilerplate in {rel}")

    def test_zero_and_low_cia_cvss_calibration_monotonicity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Bugcrowd VRT P5 informational vector (base_score == 0.0) clamps R=1, V=1, E=1
            p5 = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-287",
                cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                exposure="internet",
                mission_tier="prod",
                offline=True,
            )
            self.assertEqual(p5.cvss.base_score, 0.0)
            self.assertEqual(p5.carver_v.recuperability, 1)
            self.assertEqual(p5.carver_v.vulnerability, 1)
            self.assertEqual(p5.carver_v.effect, 1)

            # Bugcrowd VRT P4 low-CIA vector strictly outranks P5 informational vector on same repo
            p4 = assess_vulnerability(
                repo_target=tmp,
                cwe="CWE-287",
                cvss="CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
                exposure="internet",
                mission_tier="prod",
                offline=True,
            )
            self.assertGreater(p4.carver_v.raw_total, p5.carver_v.raw_total)


if __name__ == "__main__":
    unittest.main()
