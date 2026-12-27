#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Cutoff-strict prospective temporal-split benchmark for Δt (zero threat-intel leakage).

Methodology & Leakage Controls:
  - Cutoff date: 2024-01-01 (configurable via --cutoff YYYY-MM-DD).
  - Test population: All NVD CVEs published >= cutoff with an explicit CVSS v3.1/v4.0/v3.0 vector.
  - Scorer inputs: STRICTLY disclosure-time structural signals only (CVSS vector, CWE, standardized
    production posture). `in_kev=False`, `has_poc=False`, `epss=None` are forced — zero post-disclosure
    threat intelligence is supplied to `delta-t` or the CVSS baseline.
  - Ground truth: Subsequent inclusion in CISA KEV with `dateAdded >= cutoff`.
  - Fair comparison: Precision, Recall, F1, FPR, FNR, and PR-AUC compared against raw CVSS base score
    at IDENTICAL alert volumes (Top-1%, Top-5%, Top-10%, and CVSS>=9.0 matched volume). No Brier score
    is computed because neither CARVER-V nor CVSS outputs a calibrated probability.
  - Explicit Provenance Disclosure: The 207-CWE prior table (`src/delta_t/cwe.py`) is hand-authored
    domain expertise (not fitted to the corpus); the `0.3.0` zero/low-CIA clamp rules (`R/V/E-CVSS-ZERO/LOW`)
    were refined on the 280-case calibration split (`seed=20261225`) prior to this evaluation.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from delta_t.calculator import assess_vulnerability  # noqa: E402
from delta_t.repo_intel import collect_repo_telemetry  # noqa: E402
from run_benchmark import _build_fixture_repos  # noqa: E402

FEED_CACHE = Path.home() / ".cache" / "delta-t" / "census_feeds"
RESULTS_DIR = Path(__file__).resolve().parent / "results"
_CWE_RE = re.compile(r"^CWE-(\d+)$")


def _extract_nvd_vector_and_cwes(cve_obj: Dict[str, Any]) -> Tuple[Optional[str], List[str]]:
    metrics = cve_obj.get("metrics") or {}
    vec: Optional[str] = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(key) or []
        if arr and isinstance(arr, list):
            cdata = (arr[0] or {}).get("cvssData") or {}
            vstr = cdata.get("vectorString")
            if isinstance(vstr, str) and vstr.startswith("CVSS:"):
                vec = vstr.strip()
                break
    cwes: List[str] = []
    for w in cve_obj.get("weaknesses") or []:
        for desc in (w or {}).get("description") or []:
            val = str((desc or {}).get("value") or "").strip().upper()
            if _CWE_RE.fullmatch(val) and val not in cwes:
                cwes.append(val)
    return vec, cwes


def _pr_auc(y_true: List[int], scores: List[float]) -> float:
    """Compute step-wise Average Precision (PR-AUC) in pure stdlib Python."""
    total_pos = sum(y_true)
    if total_pos == 0:
        return 0.0
    paired = sorted(zip(scores, y_true), key=lambda p: p[0], reverse=True)
    tp = 0
    ap = 0.0
    for idx, (_, label) in enumerate(paired, start=1):
        if label:
            tp += 1
            ap += tp / idx
    return ap / total_pos


def _metrics_at_k(y_true: List[int], scores: List[float], k: int) -> Dict[str, Any]:
    n = len(y_true)
    k = max(1, min(k, n))
    total_pos = sum(y_true)
    total_neg = n - total_pos
    order = sorted(range(n), key=lambda i: scores[i], reverse=True)
    top_set = set(order[:k])
    tp = sum(1 for i in top_set if y_true[i] == 1)
    fp = k - tp
    fn = total_pos - tp
    tn = total_neg - fp
    prec = tp / k if k else 0.0
    rec = tp / total_pos if total_pos else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    fpr = fp / total_neg if total_neg else 0.0
    fnr = fn / total_pos if total_pos else 0.0
    return {
        "alert_volume_k": k,
        "alert_rate_pct": round(k / n * 100.0, 2) if n else 0.0,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision_pct": round(prec * 100.0, 3),
        "recall_pct": round(rec * 100.0, 2),
        "f1_pct": round(f1 * 100.0, 3),
        "fpr_pct": round(fpr * 100.0, 2),
        "fnr_pct": round(fnr * 100.0, 2),
    }


def run_temporal_split(cutoff: str = "2024-01-01", years: Tuple[int, ...] = (2024, 2025, 2026)) -> Dict[str, Any]:
    kev_path = FEED_CACHE / "cisa_kev.json"
    if not kev_path.is_file():
        raise FileNotFoundError(f"Missing cached CISA KEV catalog: {kev_path}")
    kev_data = json.loads(kev_path.read_text(encoding="utf-8"))
    post_cutoff_kevs: Dict[str, str] = {}
    for v in kev_data.get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").upper()
        d_add = str(v.get("dateAdded") or "")
        if cid and d_add >= cutoff:
            post_cutoff_kevs[cid] = d_add

    records: List[Tuple[str, str, str, List[str], int]] = []
    source_files: Dict[str, Dict[str, Any]] = {
        "cisa_kev.json": {
            "sha256": hashlib.sha256(kev_path.read_bytes()).hexdigest(),
            "catalog_version": kev_data.get("catalogVersion"),
            "date_released": kev_data.get("dateReleased"),
        }
    }
    for yr in years:
        p = FEED_CACHE / f"nvdcve-2.0-{yr}.json.gz"
        if not p.is_file():
            continue
        source_files[p.name] = {
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
            "size_bytes": p.stat().st_size,
        }
        with gzip.open(p, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        for wrap in data.get("vulnerabilities") or []:
            cve = (wrap or {}).get("cve") or {}
            cid = str(cve.get("id") or "").upper()
            pub = str(cve.get("published") or "")[:10]
            if not cid or pub < cutoff:
                continue
            if str(cve.get("vulnStatus") or "").upper() == "REJECTED":
                continue
            vec, cwes = _extract_nvd_vector_and_cwes(cve)
            if not vec:
                continue
            is_future_kev = 1 if cid in post_cutoff_kevs else 0
            records.append((cid, pub, vec, cwes, is_future_kev))

    t0 = time.perf_counter()
    y_true: List[int] = []
    cvss_scores: List[float] = []
    carver_scores: List[float] = []
    delta_t_neg_scores: List[float] = []
    ssvc_urgent_structural = 0
    cvss9_count = 0
    cvss9_kev = 0
    errors = 0

    with tempfile.TemporaryDirectory() as tmp:
        repo_paths = _build_fixture_repos(Path(tmp))
        pre_tel = collect_repo_telemetry(repo_paths["MT4_CI_SERVICE"], offline=True, use_cache=False)
        for cid, _pub, vec, cwes, is_kev in records:
            try:
                res = assess_vulnerability(
                    repo_target=repo_paths["MT4_CI_SERVICE"],
                    cwe=cwes if cwes else None,
                    cvss=vec,
                    exposure="internet",
                    mission_tier="prod",
                    data_sensitivity="standard",
                    in_kev=False,
                    has_poc=False,
                    epss=None,
                    offline=True,
                    use_cache=False,
                    precollected_repo=pre_tel,
                )
            except Exception:
                errors += 1
                continue
            y_true.append(is_kev)
            cvss_b = float(res.cvss.base_score)
            cvss_scores.append(cvss_b)
            # Tie-break CARVER-V raw total with inverse tau_a for clean equal-volume ranking
            tau_a = res.carver_v.ooda.tau_a_minutes if res.carver_v.ooda else 43200.0
            carver_scores.append(float(res.carver_v.raw_total) + (1.0 / max(tau_a, 1.0)))
            delta_t_neg_scores.append(-(res.carver_v.ooda.delta_t_minutes if res.carver_v.ooda else 0.0))
            if res.carver_v.ssvc_decision in ("ACT", "ATTEND"):
                ssvc_urgent_structural += 1
            if cvss_b >= 9.0:
                cvss9_count += 1
                if is_kev:
                    cvss9_kev += 1

    elapsed = time.perf_counter() - t0
    n = len(y_true)
    total_kev = sum(y_true)
    k_buckets = {
        "top_1_pct": max(1, int(round(n * 0.01))),
        "top_5_pct": max(1, int(round(n * 0.05))),
        "top_10_pct": max(1, int(round(n * 0.10))),
        "matched_cvss_ge_9_volume": max(1, cvss9_count),
    }

    equal_volume: Dict[str, Any] = {}
    for label, k in k_buckets.items():
        equal_volume[label] = {
            "delta_t_structural_carver": _metrics_at_k(y_true, carver_scores, k),
            "delta_t_structural_tempo": _metrics_at_k(y_true, delta_t_neg_scores, k),
            "baseline_cvss_base": _metrics_at_k(y_true, cvss_scores, k),
        }

    return {
        "benchmark_name": "delta_t_prospective_temporal_split_structural_only",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cutoff_date": cutoff,
        "years_evaluated": list(years),
        "leakage_controls": {
            "in_kev_supplied_to_scorer": False,
            "has_poc_supplied_to_scorer": False,
            "epss_supplied_to_scorer": False,
            "cwe_priors_provenance": "Hand-authored 207-CWE domain priors (not statistically fitted to NVD/KEV corpus).",
            "calibration_disclosure": "Zero/low-CIA clamp rules (R/V/E-CVSS-ZERO/LOW) were calibrated on the 280-case split (seed=20261225).",
            "brier_score_omitted_reason": "CARVER-V and CVSS are ordinal/ranking scores, not calibrated probabilities.",
        },
        "harness": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "workload": "Single-process offline assess_vulnerability() with precollected MT4_CI_SERVICE RepoTelemetry",
            "evaluated_cves": n,
            "errors": errors,
            "elapsed_seconds": round(elapsed, 2),
            "assessments_per_sec_single_core": round(n / max(elapsed, 1e-6), 1),
        },
        "population": {
            "cves_published_ge_cutoff_with_cvss": n,
            "subsequent_cisa_kevs": total_kev,
            "base_rate_pct": round(total_kev / n * 100.0, 4) if n else 0.0,
            "structural_ssvc_act_or_attend_without_intel": ssvc_urgent_structural,
            "cvss_ge_9_count": cvss9_count,
            "cvss_ge_9_kev_hits": cvss9_kev,
        },
        "ranking_pr_auc": {
            "delta_t_structural_carver": round(_pr_auc(y_true, carver_scores), 5),
            "delta_t_structural_tempo": round(_pr_auc(y_true, delta_t_neg_scores), 5),
            "baseline_cvss_base": round(_pr_auc(y_true, cvss_scores), 5),
        },
        "equal_alert_volume_comparison": equal_volume,
        "source_files": source_files,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cutoff", default="2024-01-01")
    ap.add_argument("--out", default=str(RESULTS_DIR / "temporal_split_2024.json"))
    args = ap.parse_args()
    res = run_temporal_split(cutoff=args.cutoff)
    out_p = Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "evaluated_cves": res["harness"]["evaluated_cves"],
        "subsequent_cisa_kevs": res["population"]["subsequent_cisa_kevs"],
        "structural_ssvc_act_or_attend_without_intel": res["population"]["structural_ssvc_act_or_attend_without_intel"],
        "assessments_per_sec_single_core": res["harness"]["assessments_per_sec_single_core"],
        "ranking_pr_auc": res["ranking_pr_auc"],
        "top_5_pct": res["equal_alert_volume_comparison"]["top_5_pct"],
        "matched_cvss_ge_9_volume": res["equal_alert_volume_comparison"]["matched_cvss_ge_9_volume"],
    }, indent=2))


if __name__ == "__main__":
    main()
