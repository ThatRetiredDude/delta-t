# SPDX-License-Identifier: Apache-2.0
"""Self-contained integrity tests for the hardened benchmark suite (zero network, zero large caches).

Verifies all benchmark methodology fixes:
  - Finding 1A & P2-3: Honest retrospective time-cohort classification (no day-0 snapshot claim)
  - Finding 1B: Strict post-publication KEV labeling (dateAdded <= published excluded from positives)
  - Finding 1C: Fixed right-censoring-free outcome horizons (30d, 90d, 180d; pub + h <= snapshot)
  - Finding 1D: CVSS embedded exploit-maturity / temporal metric stripping (/E:*, /RL:*, /RC:*)
  - Finding 1E: Empirical tempo study strict track uses CWE-UNKNOWN (never KEV CWE fallback)
  - Finding 1F: Dynamic NVD year derivation and SHA-256 source-file provenance
  - Finding 1G: Calibration-set overlap detection and strictly disjoint metrics
  - Claude P2-3: Tie-aware expected _metrics_at_k and _pr_auc permutation invariance
  - ChatGPT Finding 6: Production batch.py full-pipeline ranking column alignment
"""

from __future__ import annotations

from datetime import date
import gzip
import hashlib
import itertools
import json
from pathlib import Path
import random
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))
if str(REPO_ROOT / "benchmarks") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "benchmarks"))

import empirical_tempo_study  # noqa: E402
import run_benchmark  # noqa: E402
import run_temporal_split  # noqa: E402
from delta_t.batch import _OODA_RANK, _SSVC_RANK  # noqa: E402
from delta_t.calculator import assess_vulnerability  # noqa: E402
from delta_t.cvss import parse_cvss  # noqa: E402


class TestStripCvssExploitMaturity(unittest.TestCase):
    def test_strips_v40_exploit_maturity_values_preserving_base_env_and_supp(self) -> None:
        for e_val in ("A", "P", "U"):
            raw = (
                f"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
                f"/E:{e_val}/CR:H/IR:M/S:P/AU:Y/U:Amber"
            )
            cleaned, stripped = run_temporal_split.strip_cvss_exploit_maturity(raw)
            self.assertTrue(stripped, msg=f"Expected stripped=True for /E:{e_val}")
            self.assertNotIn("/E:", cleaned)
            self.assertIn("/CR:H/IR:M/S:P/AU:Y/U:Amber", cleaned)
            parsed_raw = parse_cvss(raw)
            parsed_clean = parse_cvss(cleaned)
            self.assertEqual(parsed_clean.version, "4.0")
            self.assertEqual(parsed_clean.base_score, parsed_raw.base_score)
            self.assertIsNone(parsed_clean.exploit_maturity)
            self.assertTrue(parsed_clean.safety_impact)
            self.assertEqual(parsed_clean.automatable, "Y")

    def test_strips_v31_and_v30_exploit_maturity_and_temporal_metrics(self) -> None:
        for ver in ("3.0", "3.1"):
            for e_val in ("H", "F", "P", "U"):
                raw = (
                    f"CVSS:{ver}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                    f"/E:{e_val}/RL:O/RC:C/CR:H/MAV:A"
                )
                cleaned, stripped = run_temporal_split.strip_cvss_exploit_maturity(raw)
                self.assertTrue(stripped, msg=f"Expected stripped=True for v{ver} /E:{e_val}")
                self.assertNotIn("/E:", cleaned)
                self.assertNotIn("/RL:", cleaned)
                self.assertNotIn("/RC:", cleaned)
                self.assertTrue(cleaned.endswith("/CR:H/MAV:A"))
                parsed_raw = parse_cvss(raw)
                parsed_clean = parse_cvss(cleaned)
                self.assertEqual(parsed_clean.version, ver)
                self.assertEqual(parsed_clean.base_score, parsed_raw.base_score)
                self.assertIsNone(parsed_clean.exploit_maturity)
                self.assertEqual(parsed_clean.attack_vector, "A")

    def test_not_defined_ex_and_plain_vectors_return_false_and_are_idempotent(self) -> None:
        v4_ex = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:H"
        cleaned, stripped = run_temporal_split.strip_cvss_exploit_maturity(v4_ex)
        self.assertFalse(stripped)
        self.assertNotIn("/E:", cleaned)
        self.assertIn("/CR:H", cleaned)
        cleaned2, stripped2 = run_temporal_split.strip_cvss_exploit_maturity(cleaned)
        self.assertEqual(cleaned2, cleaned)
        self.assertFalse(stripped2)

        plain = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(run_temporal_split.strip_cvss_exploit_maturity(plain), (plain, False))
        self.assertEqual(run_temporal_split.strip_cvss_exploit_maturity("9.8"), ("9.8", False))

    def test_stripping_e_a_prevents_structural_ssvc_elevation(self) -> None:
        raw_v4_ea = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A"
        clean_v4, stripped = run_temporal_split.strip_cvss_exploit_maturity(raw_v4_ea)
        self.assertTrue(stripped)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("def f(): return 1\n", encoding="utf-8")
            res_leaked = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss=raw_v4_ea,
                exposure="internet",
                mission_tier="prod",
                in_kev=False,
                has_poc=False,
                epss=None,
                offline=True,
                use_cache=False,
            )
            res_clean = assess_vulnerability(
                repo_target=str(repo),
                cwe="CWE-89",
                cvss=clean_v4,
                exposure="internet",
                mission_tier="prod",
                in_kev=False,
                has_poc=False,
                epss=None,
                offline=True,
                use_cache=False,
            )
            # Without stripping, /E:A leaks Exploitation=active -> ACT/ATTEND even with in_kev=False!
            self.assertIn(res_leaked.carver_v.ssvc_decision, ("ACT", "ATTEND"))
            # After stripping, structural-only run has Exploitation=none -> TRACK.
            self.assertEqual(res_clean.carver_v.ssvc_decision, "TRACK")


class TestTieAwareExpectedMetrics(unittest.TestCase):
    def test_metrics_at_k_exact_boundary_tie_expectation(self) -> None:
        # Score 10: 1 item (1 pos); Score 5: 4 items (2 pos); Score 1: 1 item (0 pos)
        y = [1, 1, 0, 1, 0, 0]
        scores = [10.0, 5.0, 5.0, 5.0, 5.0, 1.0]
        # k = 3 => 1 full TP from score 10, plus r=2 slots from m=4 tied items (p=2 pos) => expected TP = 1 + 2*(2/4) = 2.0
        m = run_temporal_split._metrics_at_k(y, scores, k=3)
        self.assertEqual(m["alert_volume_k"], 3)
        self.assertAlmostEqual(m["tp"], 2.0, places=6)
        self.assertAlmostEqual(m["fp"], 1.0, places=6)
        self.assertAlmostEqual(m["fn"], 1.0, places=6)
        self.assertAlmostEqual(m["precision_pct"], 66.667, places=3)
        self.assertAlmostEqual(m["recall_pct"], 66.67, places=2)
        self.assertEqual(m["boundary_tie_group_size"], 4)

    def test_pr_auc_matches_exact_brute_force_permutation_expectation(self) -> None:
        def naive_ap(y_seq: list[int], s_seq: list[float]) -> float:
            total_p = sum(y_seq)
            paired = sorted(zip(s_seq, y_seq, strict=True), key=lambda p: p[0], reverse=True)
            tp = 0
            ap = 0.0
            for idx, (_, lbl) in enumerate(paired, start=1):
                if lbl:
                    tp += 1
                    ap += tp / idx
            return ap / total_p

        cases = [
            ([1, 0], [5.0, 5.0]),
            ([1, 1, 0], [3.0, 3.0, 3.0]),
            ([1, 0, 1, 0, 1, 0], [9.0, 9.0, 5.0, 5.0, 5.0, 1.0]),
            ([0, 1, 0, 1, 1, 0, 0], [7.0, 7.0, 7.0, 4.0, 4.0, 4.0, 4.0]),
        ]
        for y, scores in cases:
            # Brute-force average of naive_ap over all within-tie-group permutations
            by_score: dict[float, list[int]] = {}
            for lbl, sc in zip(y, scores, strict=True):
                by_score.setdefault(sc, []).append(lbl)
            desc_scores = sorted(by_score.keys(), reverse=True)
            group_perms = [list(itertools.permutations(by_score[sc])) for sc in desc_scores]
            ap_vals = []
            for combo in itertools.product(*group_perms):
                flat_y = [lbl for grp in combo for lbl in grp]
                flat_s = [sc for sc, grp in zip(desc_scores, combo, strict=True) for _ in grp]
                ap_vals.append(naive_ap(flat_y, flat_s))
            expected = sum(ap_vals) / len(ap_vals)
            actual = run_temporal_split._pr_auc(y, scores)
            self.assertAlmostEqual(actual, expected, places=12)

    def test_tie_aware_metrics_and_pr_auc_invariant_under_random_permutations(self) -> None:
        rng = random.Random(20261227)
        y_base = [1 if i % 7 == 0 else 0 for i in range(120)]
        scalar_scores = [float(i % 5) for i in range(120)]
        tuple_scores = [
            (i % 2 + 1, i % 3 == 0, i % 3 + 1, float(-(i % 4) * 60), 20 + (i % 5), 5.0 + (i % 4))
            for i in range(120)
        ]

        ref_scalar_ap = run_temporal_split._pr_auc(y_base, scalar_scores)
        ref_scalar_k = run_temporal_split._metrics_at_k(y_base, scalar_scores, k=25)
        ref_tuple_ap = run_temporal_split._pr_auc(y_base, tuple_scores)
        ref_tuple_k = run_temporal_split._metrics_at_k(y_base, tuple_scores, k=25)

        indices = list(range(len(y_base)))
        for _ in range(40):
            rng.shuffle(indices)
            y_shuf = [y_base[i] for i in indices]
            s_shuf = [scalar_scores[i] for i in indices]
            t_shuf = [tuple_scores[i] for i in indices]
            self.assertEqual(run_temporal_split._pr_auc(y_shuf, s_shuf), ref_scalar_ap)
            self.assertEqual(run_temporal_split._metrics_at_k(y_shuf, s_shuf, k=25), ref_scalar_k)
            self.assertEqual(run_temporal_split._pr_auc(y_shuf, t_shuf), ref_tuple_ap)
            self.assertEqual(run_temporal_split._metrics_at_k(y_shuf, t_shuf, k=25), ref_tuple_k)


class TestTemporalCohortLabelsAndHorizons(unittest.TestCase):
    def test_fixed_horizon_right_censoring_and_strict_post_pub_filtering(self) -> None:
        snapshot = date(2025, 6, 30)
        pub_dates = [
            date(2025, 1, 1),   # idx 0: mature for 30, 90, 180; KEV at +10d -> pos in 30/90/180
            date(2025, 1, 1),   # idx 1: mature for 30, 90, 180; KEV at +60d -> neg in 30, pos in 90/180
            date(2025, 1, 1),   # idx 2: mature for 30, 90, 180; KEV at +120d -> neg in 30/90, pos in 180
            date(2025, 1, 1),   # idx 3: mature for 30, 90, 180; same-day KEV -> NEVER pos!
            date(2025, 1, 1),   # idx 4: mature for 30, 90, 180; pre-pub KEV -> NEVER pos!
            date(2025, 5, 1),   # idx 5: pub+30 <= snap, pub+90 > snap (right-censored for 90 & 180!)
            date(2025, 6, 15),  # idx 6: pub+30 > snap (right-censored for 30, 90, 180!)
        ]
        kev_dates = [
            date(2025, 1, 11),
            date(2025, 3, 2),
            date(2025, 5, 1),
            date(2025, 1, 1),
            date(2024, 12, 28),
            None,
            date(2025, 6, 20),
        ]

        idx30, y30 = run_temporal_split.build_fixed_horizon_labels(pub_dates, kev_dates, snapshot, 30)
        self.assertEqual(idx30, [0, 1, 2, 3, 4, 5])  # idx 6 right-censored!
        self.assertEqual(y30, [1, 0, 0, 0, 0, 0])

        idx90, y90 = run_temporal_split.build_fixed_horizon_labels(pub_dates, kev_dates, snapshot, 90)
        self.assertEqual(idx90, [0, 1, 2, 3, 4])     # idx 5 & 6 right-censored!
        self.assertEqual(y90, [1, 1, 0, 0, 0])

        idx180, y180 = run_temporal_split.build_fixed_horizon_labels(pub_dates, kev_dates, snapshot, 180)
        self.assertEqual(idx180, [0, 1, 2, 3, 4])
        self.assertEqual(y180, [1, 1, 1, 0, 0])

    def test_derive_nvd_years_dynamic_and_override(self) -> None:
        self.assertEqual(
            run_temporal_split.derive_nvd_years(date(2024, 1, 1), date(2026, 12, 23)),
            (2024, 2025, 2026),
        )
        self.assertEqual(
            run_temporal_split.derive_nvd_years(date(2022, 6, 15), date(2025, 3, 1)),
            (2022, 2023, 2024, 2025),
        )
        self.assertEqual(
            run_temporal_split.derive_nvd_years(date(2024, 1, 1), date(2026, 12, 23), explicit_years=[2025, 2024]),
            (2024, 2025),
        )

    def test_synthetic_end_to_end_temporal_split_controls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "feeds"
            cache.mkdir()
            # Snapshot date is 2024-08-01
            kev_blob = {
                "catalogVersion": "2024.08.01",
                "dateReleased": "2024-08-01T12:00:00Z",
                "vulnerabilities": [
                    {"cveID": "CVE-2024-0001", "dateAdded": "2024-01-05"},  # pre-pub (pub 2024-01-10)
                    {"cveID": "CVE-2024-0002", "dateAdded": "2024-01-10"},  # same-day (pub 2024-01-10)
                    {"cveID": "CVE-2024-0003", "dateAdded": "2024-01-25"},  # strictly post-pub (+15d: in 30/90/180)
                    {"cveID": "CVE-2024-0004", "dateAdded": "2024-03-10"},  # strictly post-pub (+60d: in 90/180 only)
                ],
            }
            (cache / "cisa_kev.json").write_text(json.dumps(kev_blob), encoding="utf-8")

            def _cve_item(cid: str, pub: str, vec: str, cwe: str = "CWE-89") -> dict:
                key = "cvssMetricV40" if vec.startswith("CVSS:4.0/") else "cvssMetricV31"
                return {
                    "cve": {
                        "id": cid,
                        "published": f"{pub}T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "metrics": {key: [{"cvssData": {"vectorString": vec}}]},
                        "weaknesses": [{"description": [{"value": cwe}]}],
                    }
                }

            v3_high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            v4_ea = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A"
            v3_med = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"

            nvd_2024 = {
                "vulnerabilities": [
                    _cve_item("CVE-2024-0001", "2024-01-10", v3_high),  # pre-pub KEV -> EXCLUDED
                    _cve_item("CVE-2024-0002", "2024-01-10", v3_high),  # same-day KEV -> EXCLUDED
                    _cve_item("CVE-2024-0003", "2024-01-10", v4_ea),    # post-pub KEV + /E:A stripped!
                    _cve_item("CVE-2024-0004", "2024-01-10", v3_high),  # post-pub KEV (+60d) + in calibration!
                    _cve_item("CVE-2024-0005", "2024-01-10", v3_med),   # negative, mature for 30/90/180
                    _cve_item("CVE-2024-0006", "2024-07-20", v3_med),   # negative, right-censored for 30/90/180
                    _cve_item("CVE-2024-0007", "2024-08-05", v3_high),  # published AFTER snapshot -> EXCLUDED
                ]
            }
            with gzip.open(cache / "nvdcve-2.0-2024.json.gz", "wt", encoding="utf-8") as fh:
                json.dump(nvd_2024, fh)

            corpora_p = Path(td) / "corpora.json"
            corpora_p.write_text(
                json.dumps({
                    "calibration": {
                        "cvss_31": [{"id": "CVE-2024-0004", "cve_id": "CVE-2024-0004"}],
                        "bugcrowd_vrt": [{"id": "VRT-001"}],
                    }
                }),
                encoding="utf-8",
            )

            res = run_temporal_split.run_temporal_split(
                cutoff="2024-01-01",
                feed_cache=cache,
                corpora_path=corpora_p,
            )

            # 1A: Honest retrospective classification & year tracking
            self.assertEqual(res["benchmark_name"], "delta_t_retrospective_time_cohort_structural_only")
            self.assertFalse(res["leakage_controls"]["day_0_immutable_nvd_snapshot"])
            self.assertEqual(res["snapshot_date"], "2024-08-01")
            self.assertEqual(res["years_requested"], [2024])
            self.assertEqual(res["years_loaded"], [2024])
            self.assertEqual(res["years_missing"], [])
            self.assertEqual(res["years_evaluated"], [2024])

            # 1B: Pre-pub & same-day KEV excluded; post-snapshot excluded; only post-pub KEVs are positives
            pop = res["population"]
            self.assertEqual(pop["total_cves_published_ge_cutoff_with_cvss"], 7)
            self.assertEqual(pop["excluded_post_snapshot_cve_count"], 1)
            self.assertEqual(pop["excluded_pre_nvd_kev_count"], 1)
            self.assertEqual(pop["excluded_same_day_kev_count"], 1)
            self.assertEqual(pop["excluded_pre_or_same_day_kev_count"], 2)
            self.assertEqual(pop["cves_evaluated_post_publication_cohort"], 4)
            self.assertEqual(pop["subsequent_cisa_kevs"], 2)

            # 1D: /E:A stripped -> zero structural SSVC ACT/ATTEND (no S:P present)
            self.assertEqual(pop["vectors_with_exploit_maturity_stripped"], 1)
            self.assertEqual(pop["structural_ssvc_act_or_attend_without_intel"], 0)

            # 1C: Right-censoring-free horizons exclude CVE-2024-0006 (pub 2024-07-20)
            self.assertEqual(res["fixed_horizons"]["30d"]["population"]["evaluated_cves"], 3)
            self.assertEqual(res["fixed_horizons"]["30d"]["population"]["strictly_post_publication_kevs"], 1)
            self.assertEqual(res["fixed_horizons"]["90d"]["population"]["evaluated_cves"], 3)
            self.assertEqual(res["fixed_horizons"]["90d"]["population"]["strictly_post_publication_kevs"], 2)
            self.assertEqual(res["fixed_horizons"]["180d"]["population"]["evaluated_cves"], 3)
            self.assertEqual(res["fixed_horizons"]["180d"]["population"]["strictly_post_publication_kevs"], 2)

            # 1G: Calibration overlap detected & disjoint cohort excludes CVE-2024-0004
            ov = res["calibration_overlap"]
            self.assertTrue(ov["corpora_loaded"])
            self.assertEqual(ov["calibration_overlap_count"], 1)
            self.assertEqual(ov["calibration_overlap_cves"], ["CVE-2024-0004"])
            self.assertIsNone(ov["strictly_disjoint_omitted_reason"])
            self.assertEqual(ov["strictly_disjoint_cohort"]["population"]["evaluated_cves"], 3)
            self.assertEqual(ov["strictly_disjoint_cohort"]["population"]["strictly_post_publication_kevs"], 1)

            # Finding 6: All 4 rankers present including full production batch.py rank
            expected_rankers = {
                "delta_t_full_pipeline_rank",
                "delta_t_structural_carver",
                "delta_t_structural_tempo",
                "baseline_cvss_base",
            }
            self.assertEqual(set(res["ranking_pr_auc"].keys()), expected_rankers)
            self.assertEqual(set(res["equal_alert_volume_comparison"]["top_5_pct"].keys()), expected_rankers)

            # 1F: SHA-256 provenance recorded for KEV, NVD gz, and corpora.json
            self.assertIn("cisa_kev.json", res["source_files"])
            self.assertIn("nvdcve-2.0-2024.json.gz", res["source_files"])
            self.assertIn("corpora.json", res["source_files"])
            self.assertEqual(
                res["source_files"]["cisa_kev.json"]["sha256"],
                hashlib.sha256((cache / "cisa_kev.json").read_bytes()).hexdigest(),
            )

    def test_full_pipeline_rank_key_matches_production_batch_sort_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "app.py").write_text("def handle(): return 1\n", encoding="utf-8")
            assessments = [
                assess_vulnerability(
                    repo_target=str(repo),
                    cwe="CWE-89",
                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    exposure="internet",
                    mission_tier="prod",
                    in_kev=False,
                    offline=True,
                    use_cache=False,
                ),
                assess_vulnerability(
                    repo_target=str(repo),
                    cwe="CWE-79",
                    cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    exposure="internet",
                    mission_tier="prod",
                    in_kev=False,
                    offline=True,
                    use_cache=False,
                ),
                assess_vulnerability(
                    repo_target=str(repo),
                    cwe="CWE-78",
                    cvss="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/S:P",
                    exposure="internet",
                    mission_tier="prod",
                    in_kev=False,
                    offline=True,
                    use_cache=False,
                ),
            ]
            # Production batch.py ascending sort key
            prod_sorted = sorted(
                assessments,
                key=lambda a: (
                    -_SSVC_RANK[a.carver_v.ssvc_decision],
                    0 if a.carver_v.pre_exploit_tempo_deficit else 1,
                    -_OODA_RANK[a.carver_v.ooda.status] if a.carver_v.ooda else 0,
                    a.carver_v.ooda.delta_t_minutes if a.carver_v.ooda else 0.0,
                    -a.carver_v.raw_total,
                    -a.cvss.base_score,
                ),
            )
            bench_sorted = sorted(
                assessments,
                key=run_temporal_split.full_pipeline_rank_key,
                reverse=True,
            )
            self.assertEqual([id(a) for a in bench_sorted], [id(a) for a in prod_sorted])


class TestEmpiricalTempoStudyStrictTrack(unittest.TestCase):
    def test_strict_track_uses_cwe_unknown_and_strips_exploit_maturity(self) -> None:
        nd_missing_cwe = {
            "published": "2024-03-01T00:00:00.000",
            "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
            "cvss_version": "4.0",
            "cwe": None,
            "has_exploit_ref": False,
        }
        kv_with_cwe = {
            "cveID": "CVE-2024-9999",
            "dateAdded": "2024-03-10",
            "cwes": ["CWE-78"],
            "knownRansomwareCampaignUse": "Unknown",
        }
        rec = empirical_tempo_study.build_study_record("CVE-2024-9999", nd_missing_cwe, kv_with_cwe)
        assert rec is not None
        # Strict disclosure fields MUST NOT leak KEV CWE or /E:A
        self.assertEqual(rec["cwe_disclosure"], "CWE-UNKNOWN")
        self.assertEqual(rec["cwe_family_disclosure"], "generic")
        self.assertTrue(rec["kev_cwe_fallback_avoided"])
        self.assertTrue(rec["cvss_exploit_maturity_stripped"])
        self.assertNotIn("/E:", rec["cvss_vector_structural"])
        # Retrospective metadata kept strictly separate
        self.assertEqual(rec["cwe_retrospective_kev_enriched"], "CWE-78")
        self.assertEqual(rec["cwe_family_retrospective_kev_enriched"], "injection-rce")

        corr = empirical_tempo_study.evaluate_disclosure_time_correlation([rec])
        self.assertEqual(corr["evaluated_modern_kev_with_cvss"], 1)
        self.assertEqual(corr["missing_nvd_cwe_scored_as_unknown_count"], 1)
        self.assertEqual(corr["kev_cwe_fallback_avoided_count"], 1)
        self.assertEqual(corr["vectors_with_exploit_maturity_stripped"], 1)
        self.assertEqual(corr["_scored_cwe_ids"], ["CWE-UNKNOWN"])

    def test_synthetic_run_study_records_source_file_sha256_for_kev_and_yearly_gz(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fdir = Path(td)
            kev_blob = {
                "catalogVersion": "2025.01.10",
                "dateReleased": "2025-01-10T00:00:00Z",
                "vulnerabilities": [
                    {"cveID": "CVE-2024-1001", "dateAdded": "2024-04-10", "cwes": ["CWE-78"]},
                    {"cveID": "CVE-2024-1002", "dateAdded": "2024-04-20", "cwes": ["CWE-89"]},
                ],
            }
            (fdir / "cisa_kev.json").write_text(json.dumps(kev_blob), encoding="utf-8")

            # Put CVE-2024-1001 in nvd_has_kev.json (missing CWE!) and CVE-2024-1002 only in yearly .json.gz
            nvd_has_kev = {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-1001",
                            "published": "2024-04-01T00:00:00.000",
                            "metrics": {
                                "cvssMetricV31": [{
                                    "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:H"}
                                }]
                            },
                            "weaknesses": [],
                        }
                    }
                ]
            }
            (fdir / "nvd_has_kev.json").write_text(json.dumps(nvd_has_kev), encoding="utf-8")

            nvd_2024 = {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2024-1002",
                            "published": "2024-04-05T00:00:00.000",
                            "metrics": {
                                "cvssMetricV31": [{
                                    "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                                }]
                            },
                            "weaknesses": [{"description": [{"value": "CWE-89"}]}],
                        }
                    }
                ]
            }
            with gzip.open(fdir / "nvdcve-2.0-2024.json.gz", "wt", encoding="utf-8") as fh:
                json.dump(nvd_2024, fh)

            rep = empirical_tempo_study.run_study(feeds_dir=fdir, write_output=False)
            self.assertEqual(rep["data_sources"]["nvd_matched_entries"], 2)
            self.assertEqual(rep["disclosure_time_tau_a_correlation"]["kev_cwe_fallback_avoided_count"], 1)
            self.assertEqual(rep["disclosure_time_tau_a_correlation"]["vectors_with_exploit_maturity_stripped"], 1)
            self.assertEqual(
                rep["modern_cohort_by_cwe_family_retrospective_kev_enriched"]["kev_cwe_fallback_entries_in_modern_cohort"],
                1,
            )

            # Verify exact SHA-256 and size_bytes recorded for all 3 files read
            for fname in ("cisa_kev.json", "nvd_has_kev.json", "nvdcve-2.0-2024.json.gz"):
                self.assertIn(fname, rep["source_files"])
                raw = (fdir / fname).read_bytes()
                self.assertEqual(rep["source_files"][fname]["sha256"], hashlib.sha256(raw).hexdigest())
                self.assertEqual(rep["source_files"][fname]["size_bytes"], len(raw))


class TestRunBenchmarkAblationStripsExploitMaturity(unittest.TestCase):
    def test_ablate_intel_strips_cvss_exploit_maturity(self) -> None:
        split_data = {
            "cvss_40": [
                {
                    "id": "CVE-2025-0001",
                    "cwe": "CWE-89",
                    "cvss": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:A",
                    "in_kev": True,
                    "has_poc": True,
                    "epss": 0.95,
                    "repo_profile": "MT4_CI_SERVICE",
                }
            ],
            "cvss_31": [],
            "cvss_30": [],
            "bugcrowd_vrt": [],
        }
        with tempfile.TemporaryDirectory() as td:
            repo_paths = run_benchmark._build_fixture_repos(Path(td))
            res_abl = run_benchmark.evaluate_split(split_data, repo_paths, ablate_intel=True)
            self.assertTrue(res_abl["cvss_exploit_maturity_stripped"])
            self.assertEqual(res_abl["vectors_with_exploit_maturity_stripped"], 1)
            # Stripping /E:A plus ablating in_kev/has_poc/epss must leave SSVC at TRACK (0% KEV recall)
            self.assertEqual(res_abl["kev_evaluation"]["delta_t_act_attend_recall"], 0.0)


class TestBenchmarksStrictIntegrityAndManifestGuards(unittest.TestCase):
    """ChatGPT Findings 4 & 5: Missing corpora honesty, strict manifest verification, and missing feed guards."""

    def _write_minimal_synthetic_cache(self, cache: Path, *, snapshot_released: str = "2024-08-01T00:00:00Z") -> None:
        cache.mkdir(parents=True, exist_ok=True)
        kev_blob = {
            "catalogVersion": snapshot_released[:10].replace("-", "."),
            "dateReleased": snapshot_released,
            "vulnerabilities": [
                {"cveID": "CVE-2024-0010", "dateAdded": "2024-03-01", "cwes": ["CWE-89"]},
            ],
        }
        (cache / "cisa_kev.json").write_text(json.dumps(kev_blob), encoding="utf-8")
        nvd_2024 = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-0010",
                        "published": "2024-02-01T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "metrics": {
                            "cvssMetricV31": [{
                                "cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                            }]
                        },
                        "weaknesses": [{"description": [{"value": "CWE-89"}]}],
                    }
                },
                {
                    "cve": {
                        "id": "CVE-2024-0011",
                        "published": "2024-02-05T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "metrics": {
                            "cvssMetricV31": [{
                                "cvssData": {"vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"}
                            }]
                        },
                        "weaknesses": [{"description": [{"value": "CWE-79"}]}],
                    }
                },
            ]
        }
        with gzip.open(cache / "nvdcve-2.0-2024.json.gz", "wt", encoding="utf-8") as fh:
            json.dump(nvd_2024, fh)

    def test_missing_corpora_omits_strictly_disjoint_cohort_without_fabricating_copy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "feeds"
            self._write_minimal_synthetic_cache(cache)
            missing_corpora = Path(td) / "nonexistent_corpora.json"

            res = run_temporal_split.run_temporal_split(
                cutoff="2024-01-01",
                feed_cache=cache,
                corpora_path=missing_corpora,
            )
            ov = res["calibration_overlap"]
            self.assertFalse(ov["corpora_loaded"])
            self.assertIsNone(ov["strictly_disjoint_cohort"])
            self.assertIsInstance(ov["strictly_disjoint_omitted_reason"], str)
            self.assertTrue(len(ov["strictly_disjoint_omitted_reason"]) > 10)
            self.assertIn("corpora.json", ov["strictly_disjoint_omitted_reason"])
            self.assertIsNone(ov["calibration_overlap_count"])
            self.assertIsNone(ov["calibration_overlap_post_pub_kev_count"])
            self.assertEqual(ov["calibration_overlap_cves"], [])

    def test_verify_against_manifest_rejects_unrecorded_files_and_mismatches_in_both_scripts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            manifest_path = Path(td) / "corpus_manifest.json"
            kev_sha = hashlib.sha256(b"kev").hexdigest()
            nvd24_sha = hashlib.sha256(b"nvd24").hexdigest()
            nvd_kev_sha = hashlib.sha256(b"nvd_has_kev").hexdigest()
            corpora_sha = hashlib.sha256(b"corpora").hexdigest()

            manifest = {
                "manifest_version": 2,
                "corpora_json": {"sha256": corpora_sha, "size_bytes": 7},
                "census_feeds": {
                    "cisa_kev.json": {"sha256": kev_sha, "size_bytes": 3},
                    "nvdcve-2.0-2024.json.gz": {"sha256": nvd24_sha, "size_bytes": 5},
                    "nvd_has_kev.json": {"sha256": nvd_kev_sha, "size_bytes": 11},
                },
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            # 1. Exact matches pass for both scripts
            run_temporal_split._verify_against_manifest(
                {
                    "cisa_kev.json": {"sha256": kev_sha},
                    "nvdcve-2.0-2024.json.gz": {"sha256": nvd24_sha},
                    "corpora.json": {"sha256": corpora_sha},
                },
                manifest_path=manifest_path,
            )
            empirical_tempo_study._verify_against_manifest(
                {
                    "cisa_kev.json": {"sha256": kev_sha},
                    "nvd_has_kev.json": {"sha256": nvd_kev_sha},
                },
                manifest_path=manifest_path,
            )

            # 2. Unrecorded loaded file MUST fail loudly (never silently skipped!)
            with self.assertRaises((ValueError, RuntimeError)):
                run_temporal_split._verify_against_manifest(
                    {
                        "cisa_kev.json": {"sha256": kev_sha},
                        "nvdcve-2.0-2023.json.gz": {"sha256": hashlib.sha256(b"unrecorded").hexdigest()},
                    },
                    manifest_path=manifest_path,
                )
            with self.assertRaises((ValueError, RuntimeError)):
                empirical_tempo_study._verify_against_manifest(
                    {
                        "cisa_kev.json": {"sha256": kev_sha},
                        "nvdcve-2.0-2023.json.gz": {"sha256": hashlib.sha256(b"unrecorded").hexdigest()},
                    },
                    manifest_path=manifest_path,
                )

            # 3. SHA-256 mismatch MUST fail loudly
            with self.assertRaises((ValueError, RuntimeError)):
                run_temporal_split._verify_against_manifest(
                    {
                        "cisa_kev.json": {"sha256": "0" * 64},
                        "nvdcve-2.0-2024.json.gz": {"sha256": nvd24_sha},
                    },
                    manifest_path=manifest_path,
                )
            with self.assertRaises((ValueError, RuntimeError)):
                empirical_tempo_study._verify_against_manifest(
                    {
                        "cisa_kev.json": {"sha256": kev_sha},
                        "nvd_has_kev.json": {"sha256": "f" * 64},
                    },
                    manifest_path=manifest_path,
                )

            # 4. Missing manifest file raises FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                run_temporal_split._verify_against_manifest(
                    {"cisa_kev.json": {"sha256": kev_sha}},
                    manifest_path=Path(td) / "missing_manifest.json",
                )
            with self.assertRaises(FileNotFoundError):
                empirical_tempo_study._verify_against_manifest(
                    {"cisa_kev.json": {"sha256": kev_sha}},
                    manifest_path=Path(td) / "missing_manifest.json",
                )

    def test_missing_yearly_nvd_feed_fails_by_default_and_under_reproduce_and_tracks_missing_when_allowed(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "feeds"
            # Snapshot is in 2025, cutoff is 2024-01-01 -> requests [2024, 2025], but only 2024 feed exists!
            self._write_minimal_synthetic_cache(cache, snapshot_released="2025-06-01T00:00:00Z")
            missing_corpora = Path(td) / "no_corpora.json"

            # Default run MUST raise FileNotFoundError
            with self.assertRaises(FileNotFoundError) as ctx_default:
                run_temporal_split.run_temporal_split(
                    cutoff="2024-01-01",
                    feed_cache=cache,
                    corpora_path=missing_corpora,
                )
            self.assertIn("nvdcve-2.0-2025.json.gz", str(ctx_default.exception))

            # --reproduce MUST ALWAYS raise FileNotFoundError even if allow_missing_feeds=True is forced
            manifest_path = Path(td) / "manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "manifest_version": 2,
                    "census_feeds": {
                        "cisa_kev.json": {
                            "sha256": hashlib.sha256((cache / "cisa_kev.json").read_bytes()).hexdigest()
                        },
                        "nvdcve-2.0-2024.json.gz": {
                            "sha256": hashlib.sha256((cache / "nvdcve-2.0-2024.json.gz").read_bytes()).hexdigest()
                        },
                    },
                }),
                encoding="utf-8",
            )
            with self.assertRaises(FileNotFoundError):
                run_temporal_split.run_temporal_split(
                    cutoff="2024-01-01",
                    feed_cache=cache,
                    corpora_path=missing_corpora,
                    reproduce=True,
                    allow_missing_feeds=True,
                    manifest_path=manifest_path,
                )

            # Exploratory opt-in allow_missing_feeds=True (non-reproduce) succeeds and records years accurately
            res = run_temporal_split.run_temporal_split(
                cutoff="2024-01-01",
                feed_cache=cache,
                corpora_path=missing_corpora,
                reproduce=False,
                allow_missing_feeds=True,
            )
            self.assertEqual(res["years_requested"], [2024, 2025])
            self.assertEqual(res["years_loaded"], [2024])
            self.assertEqual(res["years_missing"], [2025])
            self.assertEqual(res["years_evaluated"], [2024])
            self.assertNotEqual(res["years_loaded"], res["years_requested"])
            self.assertEqual(res["harness"]["evaluated_cves"], 2)


if __name__ == "__main__":
    unittest.main()
