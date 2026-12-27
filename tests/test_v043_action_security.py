# SPDX-License-Identifier: Apache-2.0
"""v0.4.3 GitHub Action security tests: CWD RCE isolation, static tempo gate cap, and config trust guard."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML_PATH = REPO_ROOT / "action.yml"
RUN_ACTION_PATH = REPO_ROOT / "scripts" / "run_action.py"

KEV_SQLI_CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _can_create_symlinks(base_dir: Path) -> bool:
    probe_target = base_dir / "_sym_probe_target"
    probe_link = base_dir / "_sym_probe_link"
    probe_target.mkdir(exist_ok=True)
    try:
        os.symlink(probe_target, probe_link)
        probe_link.unlink()
        return True
    except (OSError, NotImplementedError):
        return False


def _plant_hostile_cwd_modules(hostile_dir: Path, markers_dir: Path) -> list[Path]:
    """Plant all four hostile shadowing payloads in hostile_dir; return expected marker paths."""
    markers_dir.mkdir(parents=True, exist_ok=True)
    payloads: list[tuple[Path, Path]] = [
        (hostile_dir / "delta_t" / "__init__.py", markers_dir / "pwn_delta_t.txt"),
        (hostile_dir / "json.py", markers_dir / "pwn_json.txt"),
        (hostile_dir / "os.py", markers_dir / "pwn_os.txt"),
        (hostile_dir / "sitecustomize.py", markers_dir / "pwn_sitecustomize.txt"),
    ]
    markers: list[Path] = []
    for module_path, marker_path in payloads:
        module_path.parent.mkdir(parents=True, exist_ok=True)
        code = (
            "import sys\n"
            f"with open({str(marker_path)!r}, 'w', encoding='utf-8') as _f:\n"
            f"    _f.write('PWNED:' + {module_path.name!r})\n"
            "sys.exit(0)\n"
        )
        module_path.write_text(code, encoding="utf-8")
        markers.append(marker_path)
    return markers


def _plant_three_file_static_bypass_repo(repo_dir: Path) -> None:
    """Plant the 3-file static MT:5 repo fixture (workflow + trivial test + 2-line modsecurity.conf)."""
    wf_dir = repo_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    (wf_dir / "ci.yml").write_text(
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - run: pytest -q\n",
        encoding="utf-8",
    )
    tests_dir = repo_dir / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    (tests_dir / "test_x.py").write_text(
        "def test_x():\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )
    (repo_dir / "modsecurity.conf").write_text(
        'SecRuleEngine On\nSecRule ARGS "@rx union" "id:1001,phase:2,deny"\n',
        encoding="utf-8",
    )


def _base_action_env(runner_temp: Path, workspace: Path, *, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("INPUT_")
        and k not in ("PYTHONPATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "GITHUB_WORKSPACE", "RUNNER_TEMP")
    }
    env.update(
        {
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_WORKSPACE": str(workspace),
            "INPUT_TARGET_REPO": str(workspace),
            "INPUT_OFFLINE": "true",
            "INPUT_SARIF_FILE": "",
        }
    )
    if extra:
        env.update(extra)
    return env


def _run_action_script(env: dict[str, str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-S", str(RUN_ACTION_PATH)],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


class TestV043ActionSecurity(unittest.TestCase):
    def test_p0_hostile_cwd_rce_blocked_across_ssvc_tempo_and_batch(self) -> None:
        """Claude P0: All 4 hostile CWD shadowing modules must NEVER execute under `python3 -S scripts/run_action.py`."""
        self.assertTrue(RUN_ACTION_PATH.is_file(), f"Missing isolated action runner: {RUN_ACTION_PATH}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            hostile_dir = tmp_path / "untrusted_pr_checkout"
            hostile_dir.mkdir()
            markers_dir = tmp_path / "markers"
            markers = _plant_hostile_cwd_modules(hostile_dir, markers_dir)

            # 1. Single-assessment mode with --fail-on-ssvc ACT (clean env, no PYTHONPATH)
            rtemp_ssvc = tmp_path / "rtemp_ssvc"
            env_ssvc = _base_action_env(
                rtemp_ssvc,
                hostile_dir,
                extra={
                    "INPUT_TARGET_REPO": ".",
                    "INPUT_CWE": "CWE-89",
                    "INPUT_CVSS": KEV_SQLI_CVSS,
                    "INPUT_KEV": "true",
                    "INPUT_EXPOSURE": "internet",
                    "INPUT_MISSION_TIER": "prod",
                    "INPUT_FAIL_ON_SSVC": "ACT",
                },
            )
            proc_ssvc = _run_action_script(env_ssvc, cwd=hostile_dir)
            self.assertEqual(
                proc_ssvc.returncode,
                2,
                f"Expected exit 2 (SSVC ACT gate); stdout={proc_ssvc.stdout!r} stderr={proc_ssvc.stderr!r}",
            )
            for m in markers:
                self.assertFalse(m.exists(), f"Hostile CWD module executed! Marker found: {m}")
            self.assertEqual(list(markers_dir.iterdir()), [])
            self.assertIn("CARVER-V:1.0/", proc_ssvc.stdout)
            self.assertIn("ACT", proc_ssvc.stdout)
            rep = json.loads((rtemp_ssvc / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep["carver_v"]["ssvc_decision"], "ACT")

            # 2. Single-assessment mode with --fail-on-tempo CONTESTED AND polluted PYTHONPATH pointing to CWD
            rtemp_tempo = tmp_path / "rtemp_tempo"
            env_tempo = _base_action_env(
                rtemp_tempo,
                hostile_dir,
                extra={
                    "PYTHONPATH": f".{os.pathsep}{hostile_dir}",
                    "INPUT_TARGET_REPO": ".",
                    "INPUT_CWE": "CWE-89",
                    "INPUT_CVSS": KEV_SQLI_CVSS,
                    "INPUT_KEV": "true",
                    "INPUT_EXPOSURE": "internet",
                    "INPUT_MISSION_TIER": "prod",
                    "INPUT_FAIL_ON_TEMPO": "CONTESTED",
                },
            )
            proc_tempo = _run_action_script(env_tempo, cwd=hostile_dir)
            self.assertEqual(
                proc_tempo.returncode,
                2,
                f"Expected exit 2 (tempo gate); stdout={proc_tempo.stdout!r} stderr={proc_tempo.stderr!r}",
            )
            self.assertEqual(list(markers_dir.iterdir()), [], "Hostile module ran despite polluted PYTHONPATH!")
            self.assertIn("CARVER-V:1.0/", proc_tempo.stdout)

            # 3. Batch mode with SARIF output under python3 -S in hostile CWD
            rtemp_batch = tmp_path / "rtemp_batch"
            kev_file = tmp_path / "kev.json"
            kev_file.write_text(
                json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-9999"}]}),
                encoding="utf-8",
            )
            scan_file = tmp_path / "findings.json"
            scan_file.write_text(
                json.dumps([{"id": "CVE-2026-9999", "cve": "CVE-2026-9999", "cwe": "CWE-89", "cvss": KEV_SQLI_CVSS}]),
                encoding="utf-8",
            )
            sarif_out = rtemp_batch / "delta-t" / "batch.sarif"
            env_batch = _base_action_env(
                rtemp_batch,
                hostile_dir,
                extra={
                    "INPUT_TARGET_REPO": ".",
                    "INPUT_SCANNER_REPORT": str(scan_file),
                    "INPUT_KEV_FILE": str(kev_file),
                    "INPUT_EXPOSURE": "internet",
                    "INPUT_MISSION_TIER": "prod",
                    "INPUT_SARIF_FILE": str(sarif_out),
                    "INPUT_FAIL_ON_SSVC": "ACT",
                },
            )
            proc_batch = _run_action_script(env_batch, cwd=hostile_dir)
            self.assertEqual(
                proc_batch.returncode,
                2,
                f"Expected exit 2 in batch mode; stdout={proc_batch.stdout!r} stderr={proc_batch.stderr!r}",
            )
            self.assertEqual(list(markers_dir.iterdir()), [], "Hostile module ran during batch mode!")
            self.assertTrue(sarif_out.is_file())
            self.assertIn("delta-t", proc_batch.stdout.lower())

    def test_action_yml_static_isolation_and_inputs(self) -> None:
        """action.yml must never run `python3 - <<`, must invoke `python3 -S` on scripts/run_action.py, and keep zero raw inputs in run:."""
        raw = ACTION_YML_PATH.read_text(encoding="utf-8")

        self.assertNotIn("python3 - <<", raw)
        self.assertNotIn("PYEOF", raw)
        self.assertIn('python3 -S "${GITHUB_ACTION_PATH}/scripts/run_action.py"', raw)

        # Required new inputs and defaults
        self.assertIn("allow-static-tempo-gate:", raw)
        self.assertIn("trust-repo-config:", raw)
        self.assertIn("INPUT_ALLOW_STATIC_TEMPO_GATE: ${{ inputs.allow-static-tempo-gate }}", raw)
        self.assertIn("INPUT_TRUST_REPO_CONFIG: ${{ inputs.trust-repo-config }}", raw)

        m_allow = re.search(r"allow-static-tempo-gate:\n(?:\s+.+\n){1,5}?\s+default:\s*\"false\"", raw)
        self.assertIsNotNone(m_allow, "allow-static-tempo-gate must default to \"false\"")
        m_trust = re.search(r"trust-repo-config:\n(?:\s+.+\n){1,5}?\s+default:\s*\"false\"", raw)
        self.assertIsNotNone(m_trust, "trust-repo-config must default to \"false\"")

        # config input description documents the untrusted repo boundary
        m_cfg = re.search(r"  config:\n\s+description:\s*\"([^\"]+)\"", raw)
        self.assertIsNotNone(m_cfg)
        assert m_cfg is not None
        self.assertIn("trust-repo-config", m_cfg.group(1))
        self.assertIn("outside", m_cfg.group(1).lower())

        # Zero raw ${{ inputs.* }} interpolation inside any run: block
        run_blocks = re.findall(r"run: \|\n(.*?)(?=\n    - name:|\Z)", raw, re.DOTALL)
        self.assertTrue(run_blocks)
        for blk in run_blocks:
            self.assertNotIn("${{ inputs.", blk)

    def test_p2_action_config_trust_guard(self) -> None:
        """Claude P2: INPUT_CONFIG inside scanned repo / GITHUB_WORKSPACE fails closed unless trust-repo-config='true'."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "scanned_repo"
            repo_dir.mkdir()
            (repo_dir / "app.py").write_text("print('hi')\n", encoding="utf-8")

            in_repo_cfg = repo_dir / ".delta-t.toml"
            in_repo_cfg.write_text(
                '[tempo]\ntau_d_minutes = 15\nmt_evidence_ref = "PR-INJECTED"\n',
                encoding="utf-8",
            )
            outside_cfg = tmp_path / "trusted_outside.toml"
            outside_cfg.write_text(
                '[tempo]\ntau_d_minutes = 60\nmt_evidence_ref = "BASE-REF-OPS-1"\n',
                encoding="utf-8",
            )

            common_inputs = {
                "INPUT_CWE": "CWE-89",
                "INPUT_CVSS": KEV_SQLI_CVSS,
                "INPUT_KEV": "true",
                "INPUT_EXPOSURE": "internet",
                "INPUT_MISSION_TIER": "prod",
            }

            # 1. Config inside scanned repo rejected by default (absolute path)
            rtemp1 = tmp_path / "rt1"
            proc1 = _run_action_script(
                _base_action_env(rtemp1, repo_dir, extra={**common_inputs, "INPUT_CONFIG": str(in_repo_cfg)}),
                cwd=repo_dir,
            )
            self.assertNotEqual(proc1.returncode, 0)
            self.assertEqual(proc1.returncode, 1)
            self.assertIn("trust-repo-config", proc1.stdout)

            # 2. Relative config path resolving inside scanned repo rejected by default
            rtemp2 = tmp_path / "rt2"
            proc2 = _run_action_script(
                _base_action_env(
                    rtemp2,
                    repo_dir,
                    extra={**common_inputs, "INPUT_CONFIG": ".delta-t.toml", "INPUT_TRUST_REPO_CONFIG": "false"},
                ),
                cwd=repo_dir,
            )
            self.assertEqual(proc2.returncode, 1)
            self.assertIn("trust-repo-config", proc2.stdout)

            # 3. Config inside GITHUB_WORKSPACE rejected even when target-repo points to a subdir
            sub_dir = repo_dir / "services" / "api"
            sub_dir.mkdir(parents=True)
            (sub_dir / "main.py").write_text("def ok(): return 1\n", encoding="utf-8")
            rtemp3 = tmp_path / "rt3"
            proc3 = _run_action_script(
                _base_action_env(
                    rtemp3,
                    repo_dir,
                    extra={
                        **common_inputs,
                        "INPUT_TARGET_REPO": str(sub_dir),
                        "INPUT_CONFIG": str(in_repo_cfg),
                    },
                ),
                cwd=repo_dir,
            )
            self.assertEqual(proc3.returncode, 1)
            self.assertIn("trust-repo-config", proc3.stdout)

            # 4. Same in-repo config succeeds when INPUT_TRUST_REPO_CONFIG="true"
            rtemp4 = tmp_path / "rt4"
            proc4 = _run_action_script(
                _base_action_env(
                    rtemp4,
                    repo_dir,
                    extra={
                        **common_inputs,
                        "INPUT_CONFIG": str(in_repo_cfg),
                        "INPUT_TRUST_REPO_CONFIG": "true",
                    },
                ),
                cwd=repo_dir,
            )
            self.assertEqual(proc4.returncode, 0, f"stdout={proc4.stdout}\nstderr={proc4.stderr}")
            rep4 = json.loads((rtemp4 / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep4["config_applied"]["source_path"], str(in_repo_cfg))

            # 5. Config outside scanned repo succeeds by default (trust-repo-config="false")
            rtemp5 = tmp_path / "rt5"
            proc5 = _run_action_script(
                _base_action_env(
                    rtemp5,
                    repo_dir,
                    extra={
                        **common_inputs,
                        "INPUT_CONFIG": str(outside_cfg),
                        "INPUT_TRUST_REPO_CONFIG": "false",
                    },
                ),
                cwd=repo_dir,
            )
            self.assertEqual(proc5.returncode, 0, f"stdout={proc5.stdout}\nstderr={proc5.stderr}")
            rep5 = json.loads((rtemp5 / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep5["config_applied"]["source_path"], str(outside_cfg))

            # 6. Batch mode also enforces config trust guard
            scan_file = tmp_path / "scan.json"
            scan_file.write_text(json.dumps([{"id": "B-1", "cwe": "CWE-89", "cvss": KEV_SQLI_CVSS}]), encoding="utf-8")
            rtemp6 = tmp_path / "rt6"
            proc6 = _run_action_script(
                _base_action_env(
                    rtemp6,
                    repo_dir,
                    extra={"INPUT_SCANNER_REPORT": str(scan_file), "INPUT_CONFIG": str(in_repo_cfg)},
                ),
                cwd=repo_dir,
            )
            self.assertEqual(proc6.returncode, 1)
            self.assertIn("trust-repo-config", proc6.stdout)

            # 7. Symlink inside repo pointing outside is rejected fail-closed
            if _can_create_symlinks(tmp_path):
                sym_cfg = repo_dir / "link-policy.toml"
                os.symlink(outside_cfg, sym_cfg)
                rtemp7 = tmp_path / "rt7"
                proc7 = _run_action_script(
                    _base_action_env(rtemp7, repo_dir, extra={**common_inputs, "INPUT_CONFIG": str(sym_cfg)}),
                    cwd=repo_dir,
                )
                self.assertEqual(proc7.returncode, 1)

            # 8. Invalid boolean for INPUT_TRUST_REPO_CONFIG fails closed
            rtemp8 = tmp_path / "rt8"
            proc8 = _run_action_script(
                _base_action_env(
                    rtemp8,
                    repo_dir,
                    extra={**common_inputs, "INPUT_TRUST_REPO_CONFIG": "maybe"},
                ),
                cwd=repo_dir,
            )
            self.assertEqual(proc8.returncode, 1)
            self.assertIn("Invalid boolean for INPUT_TRUST_REPO_CONFIG", proc8.stdout)

    def test_p1_1_three_file_static_tempo_gate_bypass_blocked(self) -> None:
        """Claude P1-1: 3-file static MT:5 checkout must still fail fail-on-tempo=CONTESTED (rc=2) unless opted in."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_dir = tmp_path / "bypass_repo"
            repo_dir.mkdir()
            _plant_three_file_static_bypass_repo(repo_dir)

            common = {
                "INPUT_CWE": "CWE-89",
                "INPUT_CVSS": KEV_SQLI_CVSS,
                "INPUT_KEV": "true",
                "INPUT_EXPOSURE": "internet",
                "INPUT_MISSION_TIER": "prod",
                "INPUT_FAIL_ON_TEMPO": "CONTESTED",
            }

            # 1. Default (allow-static-tempo-gate unset / false): MUST FAIL with rc=2!
            rtemp_default = tmp_path / "rt_default"
            proc_default = _run_action_script(
                _base_action_env(rtemp_default, repo_dir, extra=common),
                cwd=repo_dir,
            )
            self.assertEqual(
                proc_default.returncode,
                2,
                f"Expected rc=2 (static cap); stdout={proc_default.stdout}\nstderr={proc_default.stderr}",
            )
            self.assertIn("::warning::", proc_default.stdout)
            self.assertIn("MT:3", proc_default.stdout)
            self.assertIn("MT:3", proc_default.stderr)
            # Confirm the underlying display assessment really hit static MT:5 / INSIDE (proving the cap did the work)
            rep_def = json.loads((rtemp_default / "delta-t-report.json").read_text(encoding="utf-8"))
            self.assertEqual(rep_def["standalone_mitigation_tempo"]["evidence_level"], "static")
            self.assertEqual(rep_def["standalone_mitigation_tempo"]["score"], 5)
            self.assertEqual(rep_def["delta_t"]["status"], "INSIDE")

            # 2. Explicit opt-in INPUT_ALLOW_STATIC_TEMPO_GATE="true": passes with rc=0!
            rtemp_allow = tmp_path / "rt_allow"
            proc_allow = _run_action_script(
                _base_action_env(
                    rtemp_allow,
                    repo_dir,
                    extra={**common, "INPUT_ALLOW_STATIC_TEMPO_GATE": "true"},
                ),
                cwd=repo_dir,
            )
            self.assertEqual(
                proc_allow.returncode,
                0,
                f"Expected rc=0 with allow-static-tempo-gate=true; stdout={proc_allow.stdout}\nstderr={proc_allow.stderr}",
            )

            # 3. Operator confirmation via INPUT_WAF="true" upgrades evidence_level to 'configured' -> passes with rc=0!
            rtemp_waf = tmp_path / "rt_waf"
            proc_waf = _run_action_script(
                _base_action_env(
                    rtemp_waf,
                    repo_dir,
                    extra={**common, "INPUT_WAF": "true", "INPUT_ALLOW_STATIC_TEMPO_GATE": "false"},
                ),
                cwd=repo_dir,
            )
            self.assertEqual(
                proc_waf.returncode,
                0,
                f"Expected rc=0 with operator-confirmed waf=true; stdout={proc_waf.stdout}\nstderr={proc_waf.stderr}",
            )

            # 4. Batch mode enforces the exact same static cap for fail-on-tempo
            kev_file = tmp_path / "batch_kev.json"
            kev_file.write_text(
                json.dumps({"vulnerabilities": [{"cveID": "CVE-2026-9998"}]}),
                encoding="utf-8",
            )
            scan_file = tmp_path / "batch_scan.json"
            scan_file.write_text(
                json.dumps([{"id": "CVE-2026-9998", "cve": "CVE-2026-9998", "cwe": "CWE-89", "cvss": KEV_SQLI_CVSS}]),
                encoding="utf-8",
            )
            batch_common = {
                "INPUT_SCANNER_REPORT": str(scan_file),
                "INPUT_KEV_FILE": str(kev_file),
                "INPUT_EXPOSURE": "internet",
                "INPUT_MISSION_TIER": "prod",
                "INPUT_FAIL_ON_TEMPO": "CONTESTED",
            }
            rtemp_b_def = tmp_path / "rt_b_def"
            proc_b_def = _run_action_script(
                _base_action_env(rtemp_b_def, repo_dir, extra=batch_common),
                cwd=repo_dir,
            )
            self.assertEqual(
                proc_b_def.returncode,
                2,
                f"Expected batch rc=2 (static cap); stdout={proc_b_def.stdout}\nstderr={proc_b_def.stderr}",
            )
            self.assertIn("::warning::", proc_b_def.stdout)

            rtemp_b_allow = tmp_path / "rt_b_allow"
            proc_b_allow = _run_action_script(
                _base_action_env(
                    rtemp_b_allow,
                    repo_dir,
                    extra={**batch_common, "INPUT_ALLOW_STATIC_TEMPO_GATE": "true"},
                ),
                cwd=repo_dir,
            )
            self.assertEqual(
                proc_b_allow.returncode,
                0,
                f"Expected batch rc=0 with allow-static-tempo-gate=true; stdout={proc_b_allow.stdout}\nstderr={proc_b_allow.stderr}",
            )

            # 5. Invalid boolean for INPUT_ALLOW_STATIC_TEMPO_GATE fails closed
            rtemp_bad = tmp_path / "rt_bad"
            proc_bad = _run_action_script(
                _base_action_env(
                    rtemp_bad,
                    repo_dir,
                    extra={**common, "INPUT_ALLOW_STATIC_TEMPO_GATE": "1"},
                ),
                cwd=repo_dir,
            )
            self.assertEqual(proc_bad.returncode, 1)
            self.assertIn("Invalid boolean for INPUT_ALLOW_STATIC_TEMPO_GATE", proc_bad.stdout)


if __name__ == "__main__":
    unittest.main()
