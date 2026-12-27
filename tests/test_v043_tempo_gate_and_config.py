# SPDX-License-Identifier: Apache-2.0
"""v0.4.3 Tests: Static Tempo Gate Floor (Claude P1-1), Descriptor Config Open (ChatGPT F7),
and Operator-Asserted vs. Static MT Evidence Provenance (ChatGPT F8).
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from delta_t import assess_vulnerability, load_delta_t_config
from delta_t.cli import main as cli_main
from delta_t.config import _MAX_CONFIG_BYTES
from delta_t.model import (
    MT_EVIDENCE_PROVENANCE,
    STATIC_TEMPO_GATE_FLOOR_MT,
    MitigationTempo,
    compute_ooda_metrics,
    evaluate_tempo_gate_status,
)

try:
    from jsonschema import Draft202012Validator
except ImportError:
    Draft202012Validator = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = REPO_ROOT / "schemas" / "carver-v-1.0.schema.json"
_CVSS_SQLI_98 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _write_three_file_static_fixture(root: Path) -> None:
    """Create the exact 3-file static fixture that boosts static MT from 2 -> 5."""
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "ci.yml").write_text(
        "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
        encoding="utf-8",
    )
    tests_dir = root / "tests"
    tests_dir.mkdir(exist_ok=True)
    (tests_dir / "test_x.py").write_text(
        "def test_x():\n    assert 1 + 1 == 2\n",
        encoding="utf-8",
    )
    (root / "modsecurity.conf").write_text(
        'SecRuleEngine On\nSecRule ARGS "@detectSQLi" "id:1001,phase:2,deny"\n',
        encoding="utf-8",
    )


class TestClaudeP11StaticTempoGate(unittest.TestCase):
    """Claude P1-1: Static-only MT evidence capped at MT:3 (2,880m) for --fail-on-tempo gates."""

    def test_evaluate_tempo_gate_status_pure_helper(self) -> None:
        self.assertEqual(STATIC_TEMPO_GATE_FLOOR_MT, 3)

        # MT:5 (15m) vs KEV (30m) -> raw INSIDE, static gate caps to MT:3 (2880m) -> BEHIND
        ooda_kev_mt5 = compute_ooda_metrics(
            mt_score=5,
            tau_d_minutes=15.0,
            accessibility=5,
            vulnerability=5,
            recognizability=5,
            in_kev=True,
        )
        self.assertEqual(ooda_kev_mt5.status, "INSIDE")
        self.assertEqual(
            evaluate_tempo_gate_status(ooda_kev_mt5, "static", allow_static=False),
            ("BEHIND", True),
        )
        self.assertEqual(
            evaluate_tempo_gate_status(ooda_kev_mt5, "static", allow_static=True),
            ("INSIDE", False),
        )
        self.assertEqual(
            evaluate_tempo_gate_status(ooda_kev_mt5, "configured", allow_static=False),
            ("INSIDE", False),
        )
        self.assertEqual(
            evaluate_tempo_gate_status(ooda_kev_mt5, "operational-measured", allow_static=False),
            ("INSIDE", False),
        )

        # MT:2 (14,400m) already slower than MT:3 floor -> not capped
        ooda_mt2 = compute_ooda_metrics(
            mt_score=2,
            tau_d_minutes=14400.0,
            accessibility=5,
            vulnerability=5,
            recognizability=5,
            in_kev=True,
        )
        self.assertEqual(
            evaluate_tempo_gate_status(ooda_mt2, "static", allow_static=False),
            ("BEHIND", False),
        )

        # MT:5 (15m) vs very slow attacker (14,400m): even capped to 2,880m, rho=5.0 -> INSIDE
        ooda_slow = compute_ooda_metrics(
            mt_score=5,
            tau_d_minutes=15.0,
            accessibility=2,
            vulnerability=2,
            recognizability=2,
            in_kev=False,
        )
        self.assertEqual(ooda_slow.tau_a_minutes, 14400.0)
        self.assertEqual(
            evaluate_tempo_gate_status(ooda_slow, "static", allow_static=False),
            ("INSIDE", True),
        )

    def test_three_file_static_fixture_cannot_bypass_assess_fail_on_tempo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "pr-repo"
            repo.mkdir()

            base_args = [
                "assess",
                "--repo", str(repo),
                "--cwe", "CWE-89",
                "--cvss", _CVSS_SQLI_98,
                "--exposure", "internet",
                "--mission-tier", "hvasset",
                "--kev",
                "--fail-on-tempo", "CONTESTED",
                "--offline",
                "--format", "json",
            ]

            # Step 1: Empty repo -> MT:2, BEHIND, rc=2
            out1, err1 = io.StringIO(), io.StringIO()
            with redirect_stdout(out1), redirect_stderr(err1):
                rc1 = cli_main(base_args)
            self.assertEqual(rc1, 2)
            p1 = json.loads(out1.getvalue())
            self.assertEqual(p1["standalone_mitigation_tempo"]["score"], 2)
            self.assertEqual(p1["delta_t"]["status"], "BEHIND")
            self.assertEqual(err1.getvalue(), "")

            # Step 2: Add CI workflow + trivial test -> MT:4, still BEHIND vs KEV, rc=2
            wf = repo / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "ci.yml").write_text("jobs:\n  t:\n    steps:\n      - run: pytest\n", encoding="utf-8")
            (repo / "tests").mkdir()
            (repo / "tests" / "test_x.py").write_text("def test_x():\n    assert 1 + 1 == 2\n", encoding="utf-8")

            out2, err2 = io.StringIO(), io.StringIO()
            with redirect_stdout(out2), redirect_stderr(err2):
                rc2 = cli_main(base_args)
            self.assertEqual(rc2, 2)
            p2 = json.loads(out2.getvalue())
            self.assertEqual(p2["standalone_mitigation_tempo"]["score"], 4)
            self.assertEqual(p2["delta_t"]["status"], "BEHIND")

            # Step 3: Add 2-line un-deployed modsecurity.conf -> MT:5 & display INSIDE,
            # evidence_level=="static", YET --fail-on-tempo CONTESTED MUST return rc=2!
            (repo / "modsecurity.conf").write_text(
                'SecRuleEngine On\nSecRule ARGS "@detectSQLi" "id:1001,phase:2,deny"\n',
                encoding="utf-8",
            )
            out3, err3 = io.StringIO(), io.StringIO()
            with redirect_stdout(out3), redirect_stderr(err3):
                rc3 = cli_main(base_args)
            self.assertEqual(rc3, 2, "3-file static repo MUST NOT bypass --fail-on-tempo CONTESTED")
            p3 = json.loads(out3.getvalue())
            self.assertEqual(p3["standalone_mitigation_tempo"]["score"], 5)
            self.assertEqual(p3["standalone_mitigation_tempo"]["evidence_level"], "static")
            self.assertEqual(p3["standalone_mitigation_tempo"]["evidence_provenance"], "static_analysis")
            self.assertEqual(p3["delta_t"]["status"], "INSIDE")
            self.assertIn("MT:3", err3.getvalue())
            self.assertIn("--allow-static-tempo-gate", err3.getvalue())

            # Step 3b: --fail-on-tempo BEHIND ALSO catches the 3-file static fixture (rc=2)
            out3b, err3b = io.StringIO(), io.StringIO()
            with redirect_stdout(out3b), redirect_stderr(err3b):
                rc3b = cli_main([
                    "assess",
                    "--repo", str(repo),
                    "--cwe", "CWE-89",
                    "--cvss", _CVSS_SQLI_98,
                    "--exposure", "internet",
                    "--mission-tier", "hvasset",
                    "--kev",
                    "--fail-on-tempo", "BEHIND",
                    "--offline",
                    "--format", "json",
                ])
            self.assertEqual(rc3b, 2)
            self.assertIn("MT:3", err3b.getvalue())

            # Step 3c: --config with ONLY [ssvc] overrides (no tempo confirmation) stays static & still returns rc=2
            ssvc_only_cfg = Path(td) / "ssvc_only.toml"
            ssvc_only_cfg.write_text('[ssvc]\nrole = "coordinator"\n', encoding="utf-8")
            out3c, err3c = io.StringIO(), io.StringIO()
            with redirect_stdout(out3c), redirect_stderr(err3c):
                rc3c = cli_main(base_args + ["--config", str(ssvc_only_cfg)])
            self.assertEqual(rc3c, 2)
            p3c = json.loads(out3c.getvalue())
            self.assertEqual(p3c["standalone_mitigation_tempo"]["evidence_level"], "static")
            self.assertEqual(p3c["standalone_mitigation_tempo"]["evidence_provenance"], "static_analysis")

            # Step 4a: Explicit --waf (configured / operator_asserted) -> rc=0
            out_waf, err_waf = io.StringIO(), io.StringIO()
            with redirect_stdout(out_waf), redirect_stderr(err_waf):
                rc_waf = cli_main(base_args + ["--waf"])
            self.assertEqual(rc_waf, 0)
            p_waf = json.loads(out_waf.getvalue())
            self.assertEqual(p_waf["standalone_mitigation_tempo"]["evidence_level"], "configured")
            self.assertEqual(p_waf["standalone_mitigation_tempo"]["evidence_provenance"], "operator_asserted")

            # Step 4b: Explicit --tau-d-minutes 15 --mt-evidence-ref OPS-1 (operational-measured) -> rc=0
            out_td, err_td = io.StringIO(), io.StringIO()
            with redirect_stdout(out_td), redirect_stderr(err_td):
                rc_td = cli_main(base_args + ["--tau-d-minutes", "15", "--mt-evidence-ref", "OPS-1"])
            self.assertEqual(rc_td, 0)
            p_td = json.loads(out_td.getvalue())
            self.assertEqual(p_td["standalone_mitigation_tempo"]["evidence_level"], "operational-measured")
            self.assertEqual(p_td["standalone_mitigation_tempo"]["evidence_provenance"], "operator_asserted")

            # Step 4c: Explicit --config with measured tau_d_minutes -> rc=0
            cfg_file = Path(td) / "trusted.toml"
            cfg_file.write_text(
                '[tempo]\ntau_d_minutes = 15\nmt_evidence_ref = "OPS-CFG-1"\n',
                encoding="utf-8",
            )
            out_cfg, err_cfg = io.StringIO(), io.StringIO()
            with redirect_stdout(out_cfg), redirect_stderr(err_cfg):
                rc_cfg = cli_main(base_args + ["--config", str(cfg_file)])
            self.assertEqual(rc_cfg, 0)

            # Step 4d: Explicit --allow-static-tempo-gate opt-in -> rc=0
            out_opt, err_opt = io.StringIO(), io.StringIO()
            with redirect_stdout(out_opt), redirect_stderr(err_opt):
                rc_opt = cli_main(base_args + ["--allow-static-tempo-gate"])
            self.assertEqual(rc_opt, 0)
            p_opt = json.loads(out_opt.getvalue())
            self.assertEqual(p_opt["standalone_mitigation_tempo"]["evidence_level"], "static")

    def test_three_file_static_fixture_cannot_bypass_batch_fail_on_tempo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "pr-repo"
            repo.mkdir()
            _write_three_file_static_fixture(repo)

            kev_file = root / "kev.json"
            kev_file.write_text(
                json.dumps({
                    "vulnerabilities": [{
                        "cveID": "CVE-2026-99999",
                        "dateAdded": "2026-01-01",
                        "dueDate": "2026-01-15",
                        "knownRansomwareCampaignUse": "Unknown",
                    }]
                }),
                encoding="utf-8",
            )
            report = root / "scan.json"
            report.write_text(
                json.dumps([{
                    "cve": "CVE-2026-99999",
                    "cwe": "CWE-89",
                    "cvss": _CVSS_SQLI_98,
                }]),
                encoding="utf-8",
            )

            batch_base = [
                "batch",
                "--repo", str(repo),
                "--from", str(report),
                "--kev-file", str(kev_file),
                "--exposure", "internet",
                "--mission-tier", "hvasset",
                "--fail-on-tempo", "CONTESTED",
                "--offline",
                "--format", "json",
            ]

            # Default: capped at MT:3 -> rc=2 despite displayed MT:5 / INSIDE
            out_b, err_b = io.StringIO(), io.StringIO()
            with redirect_stdout(out_b), redirect_stderr(err_b):
                rc_b = cli_main(batch_base)
            self.assertEqual(rc_b, 2, "3-file static repo MUST NOT bypass batch --fail-on-tempo")
            pb = json.loads(out_b.getvalue())
            self.assertEqual(pb["findings"][0]["standalone_mitigation_tempo"]["score"], 5)
            self.assertEqual(pb["findings"][0]["standalone_mitigation_tempo"]["evidence_level"], "static")
            self.assertEqual(pb["findings"][0]["delta_t"]["status"], "INSIDE")
            self.assertIn("MT:3", err_b.getvalue())

            # With --waf -> rc=0
            out_bw, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(out_bw):
                self.assertEqual(cli_main(batch_base + ["--waf"]), 0)

            # With --tau-d-minutes 15 --mt-evidence-ref OPS-1 -> rc=0
            out_bt, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(out_bt):
                self.assertEqual(
                    cli_main(batch_base + ["--tau-d-minutes", "15", "--mt-evidence-ref", "OPS-1"]),
                    0,
                )

            # With --allow-static-tempo-gate -> rc=0
            out_ba, _ = io.StringIO(), io.StringIO()
            with redirect_stdout(out_ba):
                self.assertEqual(cli_main(batch_base + ["--allow-static-tempo-gate"]), 0)


class TestChatGPTFinding7DescriptorConfigOpen(unittest.TestCase):
    """ChatGPT Finding 7: Descriptor-based O_NOFOLLOW + fstat + bounded read in load_delta_t_config."""

    def test_valid_config_read_via_descriptor_open(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "valid.toml"
            cfg_path.write_text(
                '[tempo]\ntau_d_minutes = 45\nmt_evidence_ref = "OPS-42"\n',
                encoding="utf-8",
            )
            real_open = os.open
            called_flags: list[int] = []

            def spy_open(path: str, flags: int, *args: object, **kwargs: object) -> int:
                called_flags.append(flags)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch("delta_t.config.os.open", side_effect=spy_open):
                cfg = load_delta_t_config(config_path=cfg_path)

            self.assertEqual(cfg.tau_d_minutes, 45.0)
            self.assertEqual(cfg.mt_evidence_ref, "OPS-42")
            self.assertEqual(len(called_flags), 1)
            expected_nofollow = getattr(os, "O_NOFOLLOW", 0)
            self.assertEqual(called_flags[0] & expected_nofollow, expected_nofollow)

    def test_symlink_rejected_both_precheck_and_o_nofollow_toctou(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_cfg = root / "real.toml"
            real_cfg.write_text("[tempo]\ntau_d_minutes = 30\n", encoding="utf-8")
            link_cfg = root / "link.toml"
            dangling_cfg = root / "dangling.toml"
            try:
                os.symlink(real_cfg, link_cfg)
                os.symlink(root / "does-not-exist.toml", dangling_cfg)
            except OSError:
                self.skipTest("symlinks unavailable in this environment")

            # Normal path catches symlink
            with self.assertRaisesRegex(ValueError, "symlink"):
                load_delta_t_config(config_path=link_cfg)

            # Dangling symlink rejected as symlink (not silently misreported)
            with self.assertRaisesRegex(ValueError, "symlink"):
                load_delta_t_config(config_path=dangling_cfg)

            # TOCTOU simulation: bypass pre-check and verify O_NOFOLLOW catches symlink atomically!
            if hasattr(os, "O_NOFOLLOW"):
                with mock.patch("delta_t.config._check_no_symlink", return_value=None):
                    with self.assertRaisesRegex(ValueError, "Refusing symlink configuration file"):
                        load_delta_t_config(config_path=link_cfg)

    def test_directory_and_fifo_non_regular_files_rejected_without_blocking_or_leaking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            subdir = root / "cfg_dir"
            subdir.mkdir()

            with self.assertRaisesRegex(ValueError, "not a regular file"):
                load_delta_t_config(config_path=subdir)

            if hasattr(os, "mkfifo"):
                fifo_path = root / "cfg.fifo"
                os.mkfifo(fifo_path)
                with self.assertRaisesRegex(ValueError, "not a regular file"):
                    load_delta_t_config(config_path=fifo_path)

            # Missing explicit file still raises clear ValueError
            with self.assertRaisesRegex(ValueError, "not found"):
                load_delta_t_config(config_path=root / "nonexistent.toml")

            # Invalid UTF-8 rejected cleanly as ValueError without leaking fd
            bad_utf8 = root / "bad_utf8.toml"
            bad_utf8.write_bytes(b"\xff\xfe[tempo]\n")
            with self.assertRaisesRegex(ValueError, "UTF-8"):
                load_delta_t_config(config_path=bad_utf8)

            # Verify descriptor is closed on error paths (no fd leak on directory / oversized)
            opened_fds: list[int] = []
            closed_fds: list[int] = []
            real_open = os.open
            real_close = os.close

            def track_open(path: str, flags: int, *args: object, **kwargs: object) -> int:
                fd = real_open(path, flags, *args, **kwargs)
                opened_fds.append(fd)
                return fd

            def track_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)

            big_cfg = root / "leak_check_big.toml"
            big_cfg.write_bytes(b"#" * (_MAX_CONFIG_BYTES + 1))
            with (
                mock.patch("delta_t.config.os.open", side_effect=track_open),
                mock.patch("delta_t.config.os.close", side_effect=track_close),
            ):
                with self.assertRaises(ValueError):
                    load_delta_t_config(config_path=subdir)
                with self.assertRaises(ValueError):
                    load_delta_t_config(config_path=big_cfg)
            # On POSIX, os.open() on a directory succeeds and is rejected after os.fstat() (2 fds
            # opened and explicitly closed). On Windows, os.open() on a directory raises EACCES
            # before allocating an fd, so only big_cfg allocates an fd (1 fd opened and closed).
            expected_opens = 1 if os.name == "nt" else 2
            self.assertEqual(len(opened_fds), expected_opens)
            self.assertEqual(opened_fds, closed_fds)

    def test_oversized_config_rejected_by_fstat_and_by_bounded_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            big_cfg = root / "big.toml"
            big_cfg.write_bytes(b"#" * (_MAX_CONFIG_BYTES + 1))

            # Fast reject via os.fstat(fd).st_size
            with self.assertRaisesRegex(ValueError, "exceeds"):
                load_delta_t_config(config_path=big_cfg)

            # Bounded read safety net even if st_size underreports (e.g. pseudo-file / growing file)
            real_fstat = os.fstat

            def spoof_small_st_size(fd: int) -> os.stat_result:
                st = real_fstat(fd)
                # Build synthetic stat_result with S_IFREG and st_size=10
                vals = list(st)
                vals[stat.ST_SIZE] = 10
                return os.stat_result(vals)

            with mock.patch("delta_t.config.os.fstat", side_effect=spoof_small_st_size):
                with self.assertRaisesRegex(ValueError, "exceeds"):
                    load_delta_t_config(config_path=big_cfg)

            # Exact boundary (_MAX_CONFIG_BYTES) succeeds cleanly
            header = b"[tempo]\ntau_d_minutes = 60\n# "
            exact_cfg = root / "exact.toml"
            exact_cfg.write_bytes(header + b"a" * (_MAX_CONFIG_BYTES - len(header)))
            cfg_ok = load_delta_t_config(config_path=exact_cfg)
            self.assertEqual(cfg_ok.tau_d_minutes, 60.0)


class TestChatGPTFinding8EvidenceProvenanceAndSchema(unittest.TestCase):
    """ChatGPT Finding 8: Unmistakable operator_asserted vs. static_analysis MT provenance."""

    def test_model_provenance_constants_and_validation(self) -> None:
        self.assertEqual(MT_EVIDENCE_PROVENANCE, ("static_analysis", "operator_asserted"))
        mt_ok = MitigationTempo(
            score=3,
            est_80pct_minutes=2880,
            guardrail_type="standard-engineering-patch",
            recommended_80pct_action="Patch",
            evidence_level="configured",
            evidence_provenance="operator_asserted",
        )
        self.assertEqual(mt_ok.evidence_provenance, "operator_asserted")

        with self.assertRaises(ValueError):
            MitigationTempo(
                score=3,
                est_80pct_minutes=2880,
                guardrail_type="standard-engineering-patch",
                recommended_80pct_action="Patch",
                evidence_provenance="magic-verified",
            )

    def test_evidence_provenance_matrix_and_cli_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            _write_three_file_static_fixture(repo)

            # 1. Pure static repo -> static_analysis
            r_static = assess_vulnerability(
                repo_target=str(repo), cwe="CWE-89", cvss=_CVSS_SQLI_98, offline=True
            )
            self.assertEqual(r_static.carver_v.mitigation_tempo.evidence_level, "static")
            self.assertEqual(r_static.carver_v.mitigation_tempo.evidence_provenance, "static_analysis")
            self.assertEqual(
                r_static.to_dict()["standalone_mitigation_tempo"]["evidence_provenance"],
                "static_analysis",
            )

            # 2. --waf -> operator_asserted
            r_waf = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss=_CVSS_SQLI_98,
                has_waf_or_flag=True,
                offline=True,
            )
            self.assertEqual(r_waf.carver_v.mitigation_tempo.evidence_level, "configured")
            self.assertEqual(r_waf.carver_v.mitigation_tempo.evidence_provenance, "operator_asserted")

            # 3. --tau-d-minutes (unreferenced & referenced) -> operator_asserted
            r_td_unreg = assess_vulnerability(
                repo_target=str(repo), cwe="CWE-89", cvss=_CVSS_SQLI_98, tau_d_minutes=30.0, offline=True
            )
            self.assertEqual(r_td_unreg.carver_v.mitigation_tempo.evidence_provenance, "operator_asserted")

            r_td_ref = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss=_CVSS_SQLI_98,
                tau_d_minutes=15.0,
                mt_evidence_ref="OPS-1",
                offline=True,
            )
            self.assertEqual(r_td_ref.carver_v.mitigation_tempo.evidence_level, "operational-measured")
            self.assertEqual(r_td_ref.carver_v.mitigation_tempo.evidence_provenance, "operator_asserted")

            # 4. --config -> operator_asserted
            cfg_file = root / "org.toml"
            cfg_file.write_text(
                '[tempo]\ntau_d_minutes = 60\nmt_evidence_ref = "CFG-1"\n',
                encoding="utf-8",
            )
            r_cfg = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss=_CVSS_SQLI_98,
                config_path=str(cfg_file),
                offline=True,
            )
            self.assertEqual(r_cfg.carver_v.mitigation_tempo.evidence_provenance, "operator_asserted")

            # 5. tested & effectiveness-verified -> operator_asserted
            r_tested = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss=_CVSS_SQLI_98,
                mt_evidence_level="tested",
                offline=True,
            )
            self.assertEqual(r_tested.carver_v.mitigation_tempo.evidence_level, "tested")
            self.assertEqual(r_tested.carver_v.mitigation_tempo.evidence_provenance, "operator_asserted")

            r_eff = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss=_CVSS_SQLI_98,
                tau_d_minutes=20.0,
                eta=0.90,
                mt_evidence_level="effectiveness-verified",
                mt_evidence_ref="DRILL-1",
                offline=True,
            )
            self.assertEqual(r_eff.carver_v.mitigation_tempo.evidence_level, "effectiveness-verified")
            self.assertEqual(r_eff.carver_v.mitigation_tempo.evidence_provenance, "operator_asserted")

            # 6. CLI text and markdown rendering clearly distinguish static vs operator-asserted
            out_txt_static = io.StringIO()
            with redirect_stdout(out_txt_static):
                rc = cli_main([
                    "assess", "--repo", str(repo), "--cwe", "CWE-89", "--cvss", _CVSS_SQLI_98,
                    "--offline", "--no-banner", "--format", "text",
                ])
            self.assertEqual(rc, 0)
            self.assertIn("static (static-analysis)", out_txt_static.getvalue())

            out_txt_op = io.StringIO()
            with redirect_stdout(out_txt_op):
                rc = cli_main([
                    "assess", "--repo", str(repo), "--cwe", "CWE-89", "--cvss", _CVSS_SQLI_98,
                    "--tau-d-minutes", "15", "--mt-evidence-ref", "OPS-1",
                    "--offline", "--no-banner", "--format", "text",
                ])
            self.assertEqual(rc, 0)
            self.assertIn(
                "operational-measured (operator-asserted; not independently verified by delta-t)",
                out_txt_op.getvalue(),
            )

            out_md_op = io.StringIO()
            with redirect_stdout(out_md_op):
                rc = cli_main([
                    "assess", "--repo", str(repo), "--cwe", "CWE-89", "--cvss", _CVSS_SQLI_98,
                    "--tau-d-minutes", "15", "--mt-evidence-ref", "OPS-1",
                    "--offline", "--format", "markdown",
                ])
            self.assertEqual(rc, 0)
            self.assertIn("operator-asserted; not independently verified by delta-t", out_md_op.getvalue())

            # 7. manual --json emits evidence_provenance
            out_man = io.StringIO()
            with redirect_stdout(out_man):
                rc_m = cli_main([
                    "manual", "-C", "5", "-A", "5", "-R", "5", "-V", "5", "-E", "5", "-Rz", "5", "-MT", "4",
                    "--json",
                ])
            self.assertEqual(rc_m, 0)
            man_payload = json.loads(out_man.getvalue())
            self.assertEqual(
                man_payload["standalone_mitigation_tempo"]["evidence_provenance"],
                "operator_asserted",
            )

            # 8. Draft 2020-12 JSON Schema validation (positive & negative)
            if Draft202012Validator is None:
                if os.environ.get("DELTA_T_REQUIRE_JSONSCHEMA") == "1":
                    self.fail("jsonschema required when DELTA_T_REQUIRE_JSONSCHEMA=1")
                return

            schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)

            for label, payload in [
                ("static", r_static.to_dict()),
                ("waf", r_waf.to_dict()),
                ("tau_d_ref", r_td_ref.to_dict()),
                ("config", r_cfg.to_dict()),
                ("effectiveness_verified", r_eff.to_dict()),
                ("manual", man_payload),
            ]:
                errs = [e.message for e in validator.iter_errors(payload)]
                self.assertEqual(errs, [], f"Schema validation failed for {label}: {errs}")

            bad_payload = copy.deepcopy(r_eff.to_dict())
            bad_payload["standalone_mitigation_tempo"]["evidence_provenance"] = "independently_verified"
            self.assertTrue(list(validator.iter_errors(bad_payload)))


if __name__ == "__main__":
    unittest.main()
