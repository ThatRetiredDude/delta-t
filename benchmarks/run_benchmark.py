#!/usr/bin/env python3
"""Execute stratified calibration, blind holdout, and 4,000-case bulk replay benchmarks on Δt.

Usage:
  PYTHONPATH=src python3 benchmarks/run_benchmark.py --split calibration --outliers
  PYTHONPATH=src python3 benchmarks/run_benchmark.py --split holdout
  PYTHONPATH=src python3 benchmarks/run_benchmark.py --split bulk_replay
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
import math
from pathlib import Path
import statistics
import sys
import tempfile
import time
from typing import Any, Dict, List, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from delta_t.calculator import assess_vulnerability  # noqa: E402
from delta_t.repo_intel import collect_repo_telemetry  # noqa: E402
from run_temporal_split import strip_cvss_exploit_maturity  # noqa: E402

CORPORA_PATH = Path(__file__).resolve().parent / ".cache" / "corpora.json"
RESULTS_DIR = Path(__file__).resolve().parent / "results"

SSVC_RANK = {"TRACK": 1, "TRACK*": 2, "ATTEND": 3, "ACT": 4}


def _build_fixture_repos(base_dir: Path) -> Dict[str, str]:
    """Create 6 realistic local repository archetypes once per benchmark run."""
    repos: Dict[str, Path] = {}

    # 1. MT5_EDGE_SERVICE: Cloudflare Worker + FastAPI + WAF + LaunchDarkly + rate limit + CI + tests
    r5 = base_dir / "mt5_edge_service"
    (r5 / ".github" / "workflows").mkdir(parents=True)
    (r5 / "src").mkdir()
    (r5 / "tests").mkdir()
    (r5 / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest -q\n",
        encoding="utf-8",
    )
    (r5 / "wrangler.json").write_text('{"name": "edge-gw", "main": "src/worker.ts"}\n', encoding="utf-8")
    (r5 / "Dockerfile").write_text("FROM python:3.12-slim\nCMD [\"python\", \"src/app.py\"]\n", encoding="utf-8")
    (r5 / "src" / "app.py").write_text(
        "from fastapi import FastAPI\nimport ldclient\nfrom slowapi import Limiter\n"
        "app = FastAPI()\napp.add_middleware(object)\nlimiter = Limiter(key_func=str)\nclient = ldclient.get()\n",
        encoding="utf-8",
    )
    (r5 / "tests" / "test_app.py").write_text(
        "def test_health():\n    x = 2 + 2\n    assert x == 4\n",
        encoding="utf-8",
    )
    repos["MT5_EDGE_SERVICE"] = r5

    # 2. MT4_CI_SERVICE: Standard modern production service (CI + tests + auth, no WAF/flags)
    r4 = base_dir / "mt4_ci_service"
    (r4 / ".github" / "workflows").mkdir(parents=True)
    (r4 / "src").mkdir()
    (r4 / "tests").mkdir()
    (r4 / ".github" / "workflows" / "ci.yml").write_text(
        "name: ci\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
        encoding="utf-8",
    )
    (r4 / "Dockerfile").write_text("FROM python:3.12-slim\nCMD [\"python\", \"src/api.py\"]\n", encoding="utf-8")
    (r4 / "src" / "api.py").write_text(
        "from fastapi import FastAPI\nimport jwt\napp = FastAPI()\ntok = jwt.decode('a', 'b', algorithms=['HS256'])\n",
        encoding="utf-8",
    )
    (r4 / "tests" / "test_api.py").write_text(
        "def test_routes():\n    res = [1, 2, 3]\n    assert len(res) == 3\n",
        encoding="utf-8",
    )
    repos["MT4_CI_SERVICE"] = r4

    # 3. MT4_HVA_GATEWAY: Federal HVA auth + payment gateway (CI + tests + crown jewels)
    r4h = base_dir / "mt4_hva_gateway"
    (r4h / ".github" / "workflows").mkdir(parents=True)
    (r4h / "src").mkdir()
    (r4h / "tests").mkdir()
    (r4h / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  t:\n    steps:\n      - run: pytest\n",
        encoding="utf-8",
    )
    (r4h / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    (r4h / "src" / "gateway.py").write_text(
        "import jwt\nimport stripe\nt = jwt.encode({'sub': '1'}, 'k')\np = stripe.PaymentIntent.create(amount=100)\n",
        encoding="utf-8",
    )
    (r4h / "tests" / "test_gw.py").write_text(
        "def test_gw():\n    val = 'ok'.upper()\n    assert val == 'OK'\n",
        encoding="utf-8",
    )
    repos["MT4_HVA_GATEWAY"] = r4h

    # 4. MT4_POPULAR_LIB: Python library with pyproject.toml + CI + tests
    r4l = base_dir / "mt4_popular_lib"
    (r4l / ".github" / "workflows").mkdir(parents=True)
    (r4l / "src" / "corelib").mkdir(parents=True)
    (r4l / "tests").mkdir()
    (r4l / "pyproject.toml").write_text('[project]\nname = "corelib"\nversion = "1.2.0"\n', encoding="utf-8")
    (r4l / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  t:\n    steps:\n      - run: pytest\n",
        encoding="utf-8",
    )
    (r4l / "src" / "corelib" / "__init__.py").write_text("def parse(x):\n    return str(x)\n", encoding="utf-8")
    (r4l / "tests" / "test_core.py").write_text("def test_parse():\n    assert str(10) == '10'\n", encoding="utf-8")
    repos["MT4_POPULAR_LIB"] = r4l

    # 5. MT3_STD_SERVICE: Tests present, no automated CI workflow
    r3 = base_dir / "mt3_std_service"
    (r3 / "src").mkdir(parents=True)
    (r3 / "tests").mkdir()
    (r3 / "Dockerfile").write_text("FROM python:3.12-slim\n", encoding="utf-8")
    (r3 / "src" / "svc.py").write_text("def handle(req):\n    return {'ok': True}\n", encoding="utf-8")
    (r3 / "tests" / "test_svc.py").write_text("def test_svc():\n    assert bool(1) is True\n", encoding="utf-8")
    repos["MT3_STD_SERVICE"] = r3

    # 6. MT2_LEGACY_MONOLITH: Legacy app with zero CI and zero tests
    r2 = base_dir / "mt2_legacy_monolith"
    (r2 / "src").mkdir(parents=True)
    (r2 / "Dockerfile").write_text("FROM python:3.9\n", encoding="utf-8")
    (r2 / "src" / "monolith.py").write_text("def legacy_run(x):\n    return x\n", encoding="utf-8")
    repos["MT2_LEGACY_MONOLITH"] = r2

    # 7. MT2_IAC_INFRA: Terraform infrastructure repo without automated test pipeline
    r2i = base_dir / "mt2_iac_infra"
    r2i.mkdir(parents=True)
    (r2i / "main.tf").write_text(
        'resource "aws_iam_role" "app" {\n  name = "app-role"\n}\n'
        'resource "aws_kms_key" "main" {\n  description = "root key"\n}\n',
        encoding="utf-8",
    )
    repos["MT2_IAC_INFRA"] = r2i

    return {k: str(v) for k, v in repos.items()}


def _rank_data(vals: Sequence[float]) -> List[float]:
    n = len(vals)
    indexed = sorted(enumerate(vals), key=lambda x: x[1])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def spearman_corr(xs: Sequence[float], ys: Sequence[float]) -> float:
    if len(xs) < 2 or len(xs) != len(ys):
        return 0.0
    rx = _rank_data(xs)
    ry = _rank_data(ys)
    mx = statistics.mean(rx)
    my = statistics.mean(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry, strict=True))
    denx = math.sqrt(sum((a - mx) ** 2 for a in rx))
    deny = math.sqrt(sum((b - my) ** 2 for b in ry))
    if denx == 0 or deny == 0:
        return 0.0
    return num / (denx * deny)


def evaluate_split(
    split_data: Dict[str, List[Dict[str, Any]]],
    repo_paths: Dict[str, str],
    show_outliers: bool = False,
    ablate_intel: bool = False,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    default_repo = repo_paths["MT4_CI_SERVICE"]
    precollected = {
        key: collect_repo_telemetry(path, offline=True, use_cache=False)
        for key, path in repo_paths.items()
    }

    records_out: List[Dict[str, Any]] = []
    paired_parity: List[Dict[str, Any]] = []
    vectors_with_exploit_maturity_stripped = 0

    for fam in ("cvss_31", "cvss_40", "cvss_30", "bugcrowd_vrt"):
        for item in split_data.get(fam, []):
            repo_key = item.get("repo_profile", "MT4_CI_SERVICE")
            rpath = repo_paths.get(repo_key, default_repo)
            exp = item.get("exposure", "internet")
            mtier = item.get("mission_tier", "prod")
            dcls = item.get("data_sensitivity", "standard")
            cvss_vec = item["cvss"]
            if ablate_intel:
                cvss_vec, was_stripped = strip_cvss_exploit_maturity(str(cvss_vec))
                if was_stripped:
                    vectors_with_exploit_maturity_stripped += 1

            res = assess_vulnerability(
                repo_target=rpath,
                cwe=item.get("all_cwes") or item["cwe"],
                cvss=cvss_vec,
                exposure=exp,
                mission_tier=mtier,
                data_sensitivity=dcls,
                epss=None if ablate_intel else item.get("epss"),
                in_kev=False if ablate_intel else (True if item.get("in_kev") else None),
                has_poc=False if ablate_intel else (True if item.get("has_poc") else None),
                offline=True,
                use_cache=False,
                precollected_repo=precollected.get(repo_key, precollected["MT4_CI_SERVICE"]),
            )
            cv = res.carver_v
            assert cv.ooda is not None
            assert cv.ssvc_inputs is not None
            rec = {
                "id": item["id"],
                "family": fam,
                "quadrant": item.get("quadrant"),
                "vrt_priority": item.get("vrt_priority"),
                "posture_tag": item.get("posture_tag", "std_prod_inet"),
                "cwe": res.cwe.cwe_id,
                "cwe_family": res.cwe.family,
                "cvss_version": res.cvss.version,
                "cvss_base": res.cvss.base_score,
                "in_kev": bool(item.get("in_kev")),
                "has_poc": bool(item.get("has_poc")),
                "epss": float(item.get("epss") or 0.0),
                "carver_raw": cv.raw_total,
                "carver_norm": cv.normalized_index,
                "axes": {
                    "C": cv.criticality,
                    "A": cv.accessibility,
                    "R": cv.recuperability,
                    "V": cv.vulnerability,
                    "E": cv.effect,
                    "Rz": cv.recognizability,
                    "MT": cv.mitigation_tempo.score,
                },
                "ssvc": cv.ssvc_decision,
                "ssvc_tuple": (
                    cv.ssvc_inputs.exploitation,
                    cv.ssvc_inputs.automatable,
                    cv.ssvc_inputs.technical_impact,
                    cv.ssvc_inputs.mission_wellbeing,
                ),
                "ooda_status": cv.ooda.status,
                "delta_t_min": cv.ooda.delta_t_minutes,
                "rho": cv.ooda.rho,
            }
            records_out.append(rec)

            # Paired CVSS v3.1 <-> v4.0 parity check on real dual-scored advisories
            if fam == "cvss_40" and item.get("paired_cvss_v31"):
                paired_vec = item["paired_cvss_v31"]
                if ablate_intel:
                    paired_vec, paired_stripped = strip_cvss_exploit_maturity(str(paired_vec))
                    if paired_stripped:
                        vectors_with_exploit_maturity_stripped += 1
                res31 = assess_vulnerability(
                    repo_target=rpath,
                    cwe=item.get("all_cwes") or item["cwe"],
                    cvss=paired_vec,
                    exposure=exp,
                    mission_tier=mtier,
                    data_sensitivity=dcls,
                    epss=None if ablate_intel else item.get("epss"),
                    in_kev=False if ablate_intel else (True if item.get("in_kev") else None),
                    has_poc=False if ablate_intel else (True if item.get("has_poc") else None),
                    offline=True,
                    use_cache=False,
                    precollected_repo=precollected.get(repo_key, precollected["MT4_CI_SERVICE"]),
                )
                r4_rank = SSVC_RANK[cv.ssvc_decision]
                r3_rank = SSVC_RANK[res31.carver_v.ssvc_decision]
                paired_parity.append({
                    "id": item["id"],
                    "cwe": res.cwe.cwe_id,
                    "v4_base": res.cvss.base_score,
                    "v31_base": res31.cvss.base_score,
                    "v4_ssvc": cv.ssvc_decision,
                    "v31_ssvc": res31.carver_v.ssvc_decision,
                    "rank_diff": abs(r4_rank - r3_rank),
                    "carver_diff": abs(cv.raw_total - res31.carver_v.raw_total),
                })

    elapsed = time.perf_counter() - t0

    # --- Compute Core Calibration Metrics ---
    cve_recs = [r for r in records_out if r["family"] in ("cvss_31", "cvss_40", "cvss_30")]
    kev_recs = [r for r in cve_recs if r["in_kev"]]
    kev_urgent_dt = sum(1 for r in kev_recs if r["ssvc"] in ("ACT", "ATTEND"))
    kev_act_dt = sum(1 for r in kev_recs if r["ssvc"] == "ACT")
    kev_cvss9 = sum(1 for r in kev_recs if r["cvss_base"] >= 9.0)
    kev_cvss7 = sum(1 for r in kev_recs if r["cvss_base"] >= 7.0)

    # High-CVSS (>= 7.0), non-KEV, low-EPSS (< 0.01) false-alarm pool
    high_cvss_low_epss = [
        r for r in cve_recs
        if r["cvss_base"] >= 7.0 and not r["in_kev"] and not r["has_poc"] and r["epss"] < 0.01
    ]
    noise_downgraded = sum(1 for r in high_cvss_low_epss if r["ssvc"] in ("TRACK", "TRACK*"))

    # Medium-CVSS (4.0 <= CVSS < 7.0) actively exploited (KEV or EPSS >= 0.10)
    med_exploited = [
        r for r in cve_recs
        if 4.0 <= r["cvss_base"] < 7.0 and (r["in_kev"] or r["epss"] >= 0.10)
    ]
    med_exp_caught_dt = sum(1 for r in med_exploited if r["ssvc"] in ("ACT", "ATTEND", "TRACK*"))
    med_exp_urgent_dt = sum(1 for r in med_exploited if r["ssvc"] in ("ACT", "ATTEND"))

    # Per-family breakdown
    per_family: Dict[str, Any] = {}
    for fam in ("cvss_31", "cvss_40", "cvss_30", "bugcrowd_vrt"):
        f_recs = [r for r in records_out if r["family"] == fam]
        if not f_recs:
            continue
        ssvc_cnt = Counter(r["ssvc"] for r in f_recs)
        ooda_cnt = Counter(r["ooda_status"] for r in f_recs)
        f_kev = [r for r in f_recs if r["in_kev"]]
        f_noise = [r for r in f_recs if r["cvss_base"] >= 7.0 and not r["in_kev"] and not r["has_poc"] and r["epss"] < 0.01]
        per_family[fam] = {
            "n": len(f_recs),
            "mean_cvss": round(statistics.mean(r["cvss_base"] for r in f_recs), 2),
            "mean_carver": round(statistics.mean(r["carver_raw"] for r in f_recs), 2),
            "ssvc_counts": dict(ssvc_cnt),
            "ooda_counts": dict(ooda_cnt),
            "kev_n": len(f_kev),
            "kev_recall_act_attend": round(sum(1 for r in f_kev if r["ssvc"] in ("ACT", "ATTEND")) / len(f_kev), 4) if f_kev else None,
            "kev_recall_cvss9": round(sum(1 for r in f_kev if r["cvss_base"] >= 9.0) / len(f_kev), 4) if f_kev else None,
            "high_cvss_low_epss_n": len(f_noise),
            "noise_compression_pct": round(sum(1 for r in f_noise if r["ssvc"] in ("TRACK", "TRACK*")) / len(f_noise), 4) if f_noise else None,
        }

    # Bugcrowd VRT P1 -> P5 monotonicity
    vrt_recs = [r for r in records_out if r["family"] == "bugcrowd_vrt"]
    vrt_std = [r for r in vrt_recs if r["posture_tag"] in ("std_prod_inet", "prod_inet_ci")]
    vrt_target = vrt_std if len(vrt_std) >= 25 else vrt_recs
    vrt_by_p: Dict[str, Any] = {}
    for p in (1, 2, 3, 4, 5):
        pr = [r for r in vrt_target if r["vrt_priority"] == p]
        if pr:
            vrt_by_p[f"P{p}"] = {
                "n": len(pr),
                "mean_cvss": round(statistics.mean(r["cvss_base"] for r in pr), 2),
                "mean_carver": round(statistics.mean(r["carver_raw"] for r in pr), 2),
                "median_carver": round(statistics.median(r["carver_raw"] for r in pr), 2),
                "urgent_pct": round(sum(1 for r in pr if r["ssvc"] in ("ACT", "ATTEND")) / len(pr) * 100.0, 1),
                "mean_delta_t_h": round(statistics.mean(r["delta_t_min"] for r in pr) / 60.0, 1),
                "ssvc": dict(Counter(r["ssvc"] for r in pr)),
            }

    # Spearman correlation between VRT severity (6 - P, so P1=5 .. P5=1) and CARVER-V / SSVC
    vrt_sev = [6 - int(r["vrt_priority"]) for r in vrt_target]
    vrt_carver_r = spearman_corr(vrt_sev, [float(r["carver_raw"]) for r in vrt_target])
    vrt_ssvc_r = spearman_corr(vrt_sev, [float(SSVC_RANK[r["ssvc"]]) for r in vrt_target])

    # Context-override invariant test: Federal HVA MT:2 P2 IDOR vs Sandbox MT:5 P1 RCE
    p2_hva = assess_vulnerability(
        repo_target=repo_paths["MT2_LEGACY_MONOLITH"],
        cwe="CWE-639",
        cvss="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        exposure="internet",
        mission_tier="hvasset",
        data_sensitivity="secrets-pii",
        epss=0.12,
        has_poc=True,
        offline=True,
        use_cache=False,
    )
    p1_sbx = assess_vulnerability(
        repo_target=repo_paths["MT5_EDGE_SERVICE"],
        cwe="CWE-89",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        exposure="internal",
        mission_tier="sandbox",
        data_sensitivity="public",
        epss=0.02,
        offline=True,
        use_cache=False,
    )

    # Cross-version parity summary
    exact_parity = sum(1 for p in paired_parity if p["rank_diff"] == 0)
    within1_parity = sum(1 for p in paired_parity if p["rank_diff"] <= 1)

    summary = {
        "mode": "structural_only_ablated" if ablate_intel else "with_live_threat_intel",
        "ablate_intel": ablate_intel,
        "cvss_exploit_maturity_stripped": ablate_intel,
        "vectors_with_exploit_maturity_stripped": vectors_with_exploit_maturity_stripped,
        "inputs_provided_to_scorer": (
            ["cwe", "cvss_structural_no_exploit_maturity", "repo_profile", "exposure", "mission_tier", "data_sensitivity"]
            if ablate_intel
            else ["cwe", "cvss", "repo_profile", "exposure", "mission_tier", "data_sensitivity", "in_kev", "has_poc", "epss"]
        ),
        "total_cases": len(records_out),
        "elapsed_sec": round(elapsed, 3),
        "cases_per_sec": round(len(records_out) / max(elapsed, 1e-6), 1),
        "kev_evaluation": {
            "kev_total": len(kev_recs),
            "delta_t_act_attend_recall": round(kev_urgent_dt / len(kev_recs) * 100.0, 2) if kev_recs else None,
            "delta_t_act_only_pct": round(kev_act_dt / len(kev_recs) * 100.0, 2) if kev_recs else None,
            "raw_cvss_ge_9_recall": round(kev_cvss9 / len(kev_recs) * 100.0, 2) if kev_recs else None,
            "raw_cvss_ge_7_recall": round(kev_cvss7 / len(kev_recs) * 100.0, 2) if kev_recs else None,
        },
        "noise_compression": {
            "high_cvss_low_epss_total": len(high_cvss_low_epss),
            "downgraded_to_track_pct": round(noise_downgraded / len(high_cvss_low_epss) * 100.0, 2) if high_cvss_low_epss else None,
            "still_urgent_pct": round((len(high_cvss_low_epss) - noise_downgraded) / len(high_cvss_low_epss) * 100.0, 2) if high_cvss_low_epss else None,
        },
        "medium_cvss_exploited_capture": {
            "total": len(med_exploited),
            "delta_t_urgent_act_attend_pct": round(med_exp_urgent_dt / len(med_exploited) * 100.0, 2) if med_exploited else None,
            "delta_t_elevated_ge_track_star_pct": round(med_exp_caught_dt / len(med_exploited) * 100.0, 2) if med_exploited else None,
            "raw_cvss_ge_7_recall": 0.0,
        },
        "cross_version_v31_v40_parity": {
            "paired_advisories": len(paired_parity),
            "exact_ssvc_match_pct": round(exact_parity / len(paired_parity) * 100.0, 2) if paired_parity else None,
            "within_1_tier_pct": round(within1_parity / len(paired_parity) * 100.0, 2) if paired_parity else None,
            "mean_abs_carver_diff": round(statistics.mean(p["carver_diff"] for p in paired_parity), 3) if paired_parity else None,
        },
        "bugcrowd_vrt_monotonicity": {
            "evaluated_n": len(vrt_target),
            "spearman_carver_vs_vrt": round(vrt_carver_r, 4),
            "spearman_ssvc_vs_vrt": round(vrt_ssvc_r, 4),
            "by_tier": vrt_by_p,
            "context_override_check": {
                "hva_mt2_p2_idor": {
                    "carver": p2_hva.carver_v.raw_total,
                    "ssvc": p2_hva.carver_v.ssvc_decision,
                    "delta_t_min": p2_hva.carver_v.ooda.delta_t_minutes if p2_hva.carver_v.ooda else None,
                },
                "sandbox_mt5_p1_sqli": {
                    "carver": p1_sbx.carver_v.raw_total,
                    "ssvc": p1_sbx.carver_v.ssvc_decision,
                    "delta_t_min": p1_sbx.carver_v.ooda.delta_t_minutes if p1_sbx.carver_v.ooda else None,
                },
                "hva_p2_outranks_sandbox_p1": (
                    p2_hva.carver_v.raw_total > p1_sbx.carver_v.raw_total
                    and SSVC_RANK[p2_hva.carver_v.ssvc_decision] > SSVC_RANK[p1_sbx.carver_v.ssvc_decision]
                ),
            },
        },
        "per_family": per_family,
    }

    if show_outliers:
        missed_kevs = [r for r in kev_recs if r["ssvc"] not in ("ACT", "ATTEND")]
        noisy_urgent = [r for r in high_cvss_low_epss if r["ssvc"] in ("ACT", "ATTEND")]
        v4_jumps = [p for p in paired_parity if p["rank_diff"] > 0]
        summary["outliers"] = {
            "missed_kevs_count": len(missed_kevs),
            "missed_kevs_sample": missed_kevs[:20],
            "high_cvss_low_epss_still_urgent_count": len(noisy_urgent),
            "high_cvss_low_epss_still_urgent_sample": noisy_urgent[:20],
            "v31_v40_ssvc_diffs": v4_jumps[:20],
        }

    return summary


def main() -> None:
    import hashlib

    ap = argparse.ArgumentParser()
    ap.add_argument("--split", choices=["calibration", "holdout", "bulk_replay"], required=True)
    ap.add_argument("--outliers", action="store_true", help="Include detailed outlier diagnostics (calibration only).")
    ap.add_argument("--ablate-intel", action="store_true", help="Withhold in_kev, has_poc, and epss from scorer (structural signals only).")
    ap.add_argument("--reproduce", action="store_true", help="Verify local corpora.json SHA-256 matches committed benchmarks/results/corpus_manifest.json.")
    ap.add_argument("--out", default=None, help="Optional JSON output path.")
    args = ap.parse_args()

    if args.reproduce:
        manifest_path = Path(__file__).resolve().parent / "results" / "corpus_manifest.json"
        if not manifest_path.is_file():
            raise SystemExit(f"Missing corpus manifest: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_sha = manifest.get("corpora_json", {}).get("sha256")
        if not CORPORA_PATH.is_file():
            raise SystemExit(f"Missing local corpus {CORPORA_PATH}; cannot verify --reproduce without matching snapshot.")
        actual_sha = hashlib.sha256(CORPORA_PATH.read_bytes()).hexdigest()
        if expected_sha and actual_sha != expected_sha:
            raise SystemExit(
                f"Corpus drift detected for --reproduce: local {CORPORA_PATH} sha256={actual_sha} != manifest sha256={expected_sha}"
            )

    corpora = json.loads(CORPORA_PATH.read_text(encoding="utf-8"))
    split_data = corpora[args.split]

    with tempfile.TemporaryDirectory() as tmp:
        repo_paths = _build_fixture_repos(Path(tmp))
        summary = evaluate_split(split_data, repo_paths, show_outliers=args.outliers, ablate_intel=args.ablate_intel)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
